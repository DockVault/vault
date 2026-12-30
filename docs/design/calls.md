# Calls

Status: new in 0.40.0. Calls between two people are experimental and group calls are a preview; both are off until an
administrator turns them on. Since 0.42.1 every call is encrypted from browser to browser, also through a media server
(sections 5b to 5f), and there is no other kind. This document says how calls work, and gives each decision with its
reason.

## 1. What people get

**Calling.** In a conversation between two people, the header has two buttons: a video call and an audio call. A
call fills the window: the other person's picture (or their initials, with a ring that moves while they speak), one's
own picture small in the corner, and a bar of controls: mute, camera on or off, show a screen (the whole screen, a
window or a browser tab), the microphone, camera and speaker in use, and Leave. "Shrink the call" turns it into a
small window in the corner that stays while the person moves to any other page of the app; "Open the call" brings it
back. The small window can be dragged elsewhere with the mouse. On a touch screen the call is instead a small tab at
the edge of the screen (see "A call made small on a phone" below). The top of the call says how long it has lasted, "Encrypted between the people in this call" once that is so, and
whether this person has checked it ("Check this call", section 5c). With the keyboard, the
call takes the focus when it fills the window, Tab goes round its controls without leaving it, Escape shrinks it, and
the focus goes back where it was when the call shrinks or ends; a control keeps the focus while the call redraws.

**How the connection is doing.** The top of the call shows a sign for the other person: three bars and "Good", two and
"Fair", one and "Poor" (never colour alone), with a plain tooltip ("Connection with ada: poor: the sound and picture
may break up."). When it is this person's own side that struggles, the call says so above the controls, in plain
words that say what will help ("Your connection is struggling: turning video off will help."; "Your device is
struggling" when the processor cannot keep up); it is read out once when it changes. Meanwhile the camera's picture
is sent smaller and slower (a screen shown only slower, so its text stays readable), and as before once the
connection is good again. Group calls show the same sign on each person's tile. See "How the connection is doing" in
§2 for how it is measured.

**The connection lost.** When nothing arrives any more, the call says so within about two seconds, over its whole view
and in the small window: "Connection lost. Reconnecting...", with the time since. It is read out once, and a short
sound plays, another when the connection is back. The call goes on by itself when it can. The controls stay in reach,
so the person can also leave. The other side sees the screen too once it stops hearing this one. In a group call the
screen is for this person's own network; one other person who cannot be heard is shown on their own tile. See
"Noticing a lost connection" in §2.

**A call made small on a phone** is a tab at the edge of the screen: an arrow, the other person's initials, whether
they are muted (in a group call, whether one's own microphone is off), and the lost connection while there is one. A
tap opens the call. Pressed for a second, the tab can be moved up and down and to the other side; its place is kept in
that browser. It never covers the top bar, the main buttons or the box a message is written in: where one of them is in
its place, it stands beside it until that is gone. With a keyboard, Enter opens the call and the arrow keys move the
tab.

**The sounds.** There are four sets, each with a ring, a sound for a lost connection and one for its return: Motif,
Chime, Bells and Piano. Each person picks theirs under Your account, where each sound has a Play button; the choice is
kept with the account. Until then the vault's default is used ("Sounds of calls" in Settings, Chats and rooms). The
sounds are notes the page plays itself (`static/js/sounds.js`, `static/js/call-sounds/`): there are no sound files, and
all four sets are scripts of the page like any other, so the sound of a lost connection is there when the network is
not. If the sets' files did not arrive, a plain ring is played.

**Being called.** A card appears in the corner of whatever page the person is on, with who is calling, a ring, and
Decline / Accept (and, for a video call, Accept with video). The page's title
blinks while it rings. The card never takes the focus, so a person typing goes on typing. Every tab of the person rings; answering in one stops the others. A page opened while a call
rings shows the card at once.

**Signed in through a call.** During a call the vault keeps you signed in, up to the sign-in's limit. When the sign-in
would end while a two-person call is going (answered and connected, not while it only rings) or while the tab has its
place in a group call with someone else connected to it, the page renews it as "Stay signed in" does
(`static/js/session-watch.js`, which asks each call script's `connected()`), with no question. A group call counts for
20 s more after its last connection with another person goes down (a connection set up again after a network change,
someone reloading); alone in a call, or with nobody else reached, a tab gets the question like any other, so an
unattended tab left in a call of one is signed out as usual. A renewal the vault refuses for the sign-in (its limit,
"Stay signed in for at most", reached; a second factor now required) does not cut the person out of the call a minute
early: a small notice over the call (gone when the call ends), not a dialog, says when the sign-in ends and the vault's
reason ("Your sign-in ends at 14:05: ..."), the call carries on, and the session runs to its own end, where the person
is signed out with that reason on the sign-in screen. The other tabs of the session are told: none offers "Stay signed
in" (its dialog closes if it is open), and each signs out at the end with the same reason. So are the tabs opened or
reloaded after it: the refusal is kept beside the token (its last 24 characters and the vault's sentence) until the
sign-out. The call itself is ended 5 s before that, while the token still works, so the vault takes its end and the
other side closes at once (sent with the sign-out, it would carry a token that has run out); the notice stays through
those seconds, the one word of why, until the sign-out gives the same reason. Only a refusal by a rule of the sign-in
or of renewing it (any of them, whatever provider it names) does that
(the sentences the page knows for them, `static/js/app.js`); a refusal of the account itself (locked or made inactive by
an administrator, an answer that clears the site's data) signs out at once, in a call or not. Any other failure (too
many requests, the vault busy, no answer within 15 s) is tried again twice, 15 s apart, while a try could still be
answered or given up before the session's end; then the question opens with the vault's words. Whatever becomes of a
renewal in a call (the call ended while it was on its way too: then no notice), the
session's own end stays armed. A temporary credential's sign-in is never renewed, in a call or not. Once the call is
over, the question comes back as before; "Stay signed in" pressed outside a call and refused signs out at once, as it
always has.

**In the conversation.** Each call leaves one line, read by both: "Call · 12 min", "Video call · 40 s", "Missed call"
(red, for the person who missed it), "Call declined", "Call cancelled", with "Call again" or "Call back". The list of
conversations shows "Call" or "Missed call" as the last message.

**For the administrator** (Settings, Chats and rooms): calls on or off (off until turned on: calls are experimental), video in calls, showing a screen, and "Hide network
addresses in calls" (every call through the relay). The deployment's call relay is set up by `dockvault.py setup`.

## 2. How it works

**How the connection is doing** (static/js/call_quality.js, used by both pages). Every 2.5 s the page reads each of
its connections' statistics (`getStats`): the time there and back of the pair in use, what the other side reports
lost of what this side sent (`remote-inbound-rtp`), what this side lost of what came in, its jitter and the pictures
that froze since the reading before, what holds back the picture sent (`qualityLimitationReason`: the upload or the
processor) and the room the browser sees on the way out (`availableOutgoingBitrate`). A reading is poor at 0.5 s
there and back, 8 % lost, 100 ms of jitter or two frozen pictures; fair at 0.25 s, 2 %, 30 ms, one frozen picture,
a picture held back, or under 100 kbit/s of room while sending one; else good. The level shown moves only when
readings say so twice in a row to worse, or three times in a row to better, so it does not flicker; the first two
readings of a connection only start the counts (a connection starting is still finding how much it can send). A
connection whose picture is held back by this side's upload or processor (or whose other side loses 8 % of what it
sends) two readings in a row is lowered a step, at most two: the camera's picture half the size and half the frames,
then a quarter of the size and a third of the frames (never under 5 a second), with the rate cut alike; a screen shown
keeps its size and drops to half, then a quarter, of its frames. The browser says the picture is held back for
bandwidth whenever its encoder has fewer bits than the picture wants, and those bits are the lower of the room on the
way out and the rate the page gives the picture: with room for all of that rate, the rate is what holds it back, not
the upload, and the reading counts as nothing holding it back (a picture hard to compress, a noisy camera or much
movement, is held back so at every step; counted against the upload, it took a call with room to spare to the lowest
step and kept it there). Four readings with nothing holding back what is sent
raise it a step: a reading slow there and back, poor only for what comes in, with some of what is sent lost on the way
(under 8 %) or with little room on the way out counts toward a raise too, as none of these lowers what is sent (a raise
goes back to what the connection carried before it was lowered, and its trial undoes one it cannot carry); one held
back starts the count again. A raise is on trial for eight readings, or as many as it waited when more,
and until nothing holds the picture back, then watched for 32 readings more (80 s), as a limit can take that long to
come back while the rate climbs: undone in either (the connection could not carry more after all), the next raise
waits twice as many readings, at most 32 (80 s); held through both, the next waits half as many, at least four. So a
steady upload limit is not tried every ten seconds, whether it comes back a few readings after each raise or over a
minute after, and one that has passed is not kept for the rest of the call. The hint about this person's own side
shows when what they send is held back on most of their connections while lowered for it, or, in a call with two
connections or more, when all of them are poor; one poor connection among good ones is the other person's side, and
is only shown on their sign. What held a picture back counts only while a picture is sent, so turning the camera off or
stopping a screen, as the hint advises, takes it back rather than saying the sound may break up. What held a connection
back is held as the level shown is: set as it is lowered for it (and at the lowest step kept as first given, so the
processor and the upload taking turns do not change the words), kept while a raise is on trial, and let go once nothing
has held it back for as long as a raise waits and is tried, and eight readings more, lowered or not (50 s at best). So
the hint is neither taken back and read out again with each reading or each raise tried (a limit that comes back well
after each raise may take it back a few times while the wait grows, and not once it is the longest), nor left up once
the connection carries what is sent. The statistics stay in the browser:
nothing of them is sent to the server or written to the console.

The call runs between the two browsers over WebRTC. The sound, the picture and a shared screen go from one browser to
the other, never through the vault's server, and are encrypted twice: by the pages, with keys the server never has
(sections 5b and 5c), and by the connection between the browsers (DTLS-SRTP). The server:

1. rings: `POST /chat/conversations/{id}/calls` records the call (`chat_calls`) and sends a call frame to the other
   person's sessions over the existing live socket (`ring`);
2. answers: `POST /chat/calls/{id}/answer` from one tab of the person rung. Each tab picks a random name for itself
   (`device`), so the server knows which two tabs are in the call;
3. passes the browsers' setup messages (`POST /chat/calls/{id}/signal`): the caller's session description, the
   callee's answer, and each side's network candidates, from one tab of the call to the other only, rebuilt from the
   fields WebRTC writes and bounded in size;
4. keeps the call's state: each tab says it is still there every 15 s (`alive`); an unanswered call is missed after
   45 s, and an answered call one side of which has been silent for 75 s has ended (each side's last word is kept
   apart, so one side alone cannot keep a call going). Both are noticed whenever the call is next looked at; the
   server also looks at a ringing call again a moment after its 45 s (one thread of the process that started it
   keeps every such look, in the order they fall due), so a missed call is told even when no page looks at it again
   (after a restart in between, or when no look could be set, the next look ends it). A call that ended because its
   time ran out is audited as the server's own act (`chat_call_closed`, naming no one and no address), whoever's
   request happened to find it over; a hang-up or a decline is the person's (`chat_call`). A call is ended only under its conversation's lock, read again under it, so a
   call two requests find over at once ends once, with one line, one audit entry and one word to each side. A page that
   answered but does not connect within 25 s hangs up;
5. ends it (`end`, `decline`), writes its line in the conversation, records it in the audit log, and tells both sides.

Speed: the caller's page prepares its keys and its connection while the call rings. Its first offer needs the other
side's public key, so it goes out the moment they answer. Both sides open one audio and one video channel from the
start, so turning the camera on in an audio call and showing a screen swap what is sent (`replaceTrack`) without a
new negotiation. Mute, camera and screen states go on a data channel between the two browsers, not through the
server. A connection that fails before the call ever connected is tried once more by the caller (an ICE restart), and
the call ends if that has not worked within 15 s.

**Noticing a lost connection** (`static/js/call_connection.js`). A browser calls a connection "disconnected" only after
about five seconds, so the page looks for itself, twice a second, at how much has arrived. After one second of silence
it asks on the data channel (`ping`), and the other page answers (`pong`): every word that comes over the channel is a
sign of life. So an unplugged microphone is not taken for a lost connection. The receipt of the question is not enough:
Chromium counts it, Firefox shows a page neither the packets of the path nor those of the channel, and there a listener
ended a whole call 47 s after the other person's microphone had gone. A page of an older version does not answer; it
gives what it gave before, no less. After two seconds of silence the connection counts as lost, after one while the
app's own socket has just closed, and at once when the device says it is offline. A browser that does not count what
arrives is judged by the connection's own state only.

A connection can also be up, and carry no sound. When nothing of the sound has come for five seconds from somebody whose
microphone is on, "No sound comes" stands in the place of the bars that show how good the connection is. Nothing is set
up anew for it: a microphone kept by another program looks the same from outside.

Both sides then set the connection up anew. Only the caller offers new addresses, so two offers never cross; the person
called asks for them (`restart`). The server takes an offer from the caller only, and an answer from the person
called only. Each offer has a number (`try`), the first one too, that its answer gives
back, so a late answer to an earlier offer is ignored. Setup messages are taken in one after another, and the person
called puts their microphone and picture on the lines of every offer: two offers a few milliseconds apart would
otherwise leave the second one's lines empty. The first offer of a call is said again every 3 s until it is answered. A
request for an offer that comes a moment after one went out is answered with another one half a second later, if the
first is still unanswered: it may have been lost just before their socket opened. Connecting anew is done at once when
the device comes back online or changes networks, whether or not the loss was noticed, and again after 3 s without an
answer or 8 s without a connection. In a group call each pair does the same, the side that offered at the start
offering again. After 45 s without the other side the call ends; a group call ends for a person whose own connection
has been gone that long, so their microphone and camera are let go.

An offer for another network names the addresses this device has there in its own text, as far as the browser finds
them within 0.3 s; those found later follow it one by one, as those of a first offer do. In a group it is the same. An
address said beside the offer only can arrive after the first packet from it.

**The rank of an address.** A browser gives each of its addresses a rank, and of two ways it takes the one whose lower
rank is higher. Chromium does not even try a way that ranks below the one in use until nothing has come over that one
for two and a half seconds, though the network at its end is gone. On another network the new way ranks lower more
often than not: Firefox ranks one adapter below the other, an own address ranks above one behind a router that
translates addresses, IPv6 above IPv4, and a way learned from a packet, before any message named it, below the named
ones. Firefox answers so fast that its packet mostly comes first. So the page writes the ranks that the other side gets
(`ranked` in static/js/call_connection.js). Those of each search for addresses stand above those of every search
before it, in the order that the browser gave them. All of them stand below the rank of an address nobody named, and
above those of a relay, so a call still goes through a relay only when nothing else works. Both sides do so in every
offer, in every answer and for every address said by itself, between two and in a group. No address is added or left
out. A page of an earlier release takes these ranks as it takes any other. Its own addresses keep the ranks of its
browser, so with such a page on one side some of the silences below last as long as they did before.

One kind of way in use has a rank that no page wrote: one to an address that nobody named, learned from a packet. It
comes about on a network that translates addresses, where no server says which address is seen from outside (none is
set by default), and where the first packet came before the name, as it can between two Chromium. The addresses of the
next network would rank below it, and the silence would last longer than without all this. So the page that hears of
them raises them above that rank before its browser gets them (`raised` in static/js/call_connection.js), and those of
every later search too. An address nobody named then ranks below the way in use again: after that, moving to a network
that translates takes about as long as it did before.

**How long it is silent** when the old network is gone at once. Measured on Linux with Chromium 160 and Firefox 162, on
the vault's own pages, whose requests went over the network that changed. Two people with a router between them, to
another adapter, to another address and to or from a network that translates addresses, five to twelve times for each
case. Both hear nothing for about the same time, except where two times are given:

| Who changes networks | Usual silence | The longest |
|---|---|---|
| Firefox, who had called | 0.5 to 0.7 s | 2.1 s |
| Firefox, who was called | 1.4 to 1.6 s | 3.1 s |
| Chromium, with another address on the same adapter | 0.5 to 0.8 s | 2.1 s |
| Chromium, to another adapter | 2.0 to 2.2 s | 2.4 s |
| Chromium, to a network that translates addresses | up to 2.3 s | 3.8 s |
| Firefox, who had called, from such a network to one that does not translate | 0.7 to 1.0 s | 1.7 s |
| Firefox, who was called, the same | 2.7 s | 4.8 s |
| Chromium, the same | 0.8 to 2.2 s | 2.4 s |
| Either, from such a network to another one, or to one again later in the call | 1.6 to 3.6 s, the other person from 0.5 s | 4.9 s |

Two things keep it from being shorter. Chromium tells nobody of another network before two seconds have passed on
Linux, neither the page nor its own connections. And somebody who was called asks for new addresses instead of
offering them: that request first goes out on a line to the vault that went with the old network, and is given up after
one second. In a call that may use only the relay, a person in Firefox whom Chromium had called hears nothing for about
2.6 s (measured on two plain pages): what Firefox sends first comes from the relay with a rank below those that the
page writes. Windows, macOS, phones and Safari were not measured.

In a group of three with direct connections it is the same for each pair with the person who changes networks (4.8 s at
most), and the others go on hearing each other. Through a media server it is about two seconds as well (section 5f).

In a group call an offer that nobody has answered is said again as it is, twice at most and with the same number,
before one with new addresses takes its place: after 20 s for a first connection, after 3 s for one in the place of a
connection that was up. A late answer then still fits, whichever of the two it was made for. If every offer were a new
one, its answer would find another in its place as soon as answers take longer than the time between two offers, and no
pair would come up. A second answer changes nothing. Each repeat counts as one of the three tries, so a pair that
cannot be reached is said to be so as soon as before (80 s). The offer is not kept when this device's own network went,
when the app's socket opens again, when the other side asks for new addresses or when somebody presses "Try again":
then a new one goes. The same offer has the same half of the pair's secret; an answer with another half means that the
other side has begun anew, and so does this one.

New addresses do not help when the connection itself has ended. Firefox ends a connection's own encryption when a
message has to go out over it, or has to be repeated, while new addresses are being tried and no way stands. So the page
asks for no sign of life while an offer or a request for one is without an answer, nor while the browser tries new
addresses (`asks` in static/js/call_connection.js). It can still happen: a page cannot see or stop everything that
Firefox sends there. The other browser can go on calling the connection connected. In a call between two the page sees
that (the state of a sender's transport is "failed") and replaces the connection: another one, with a certificate of
its own, in the same call, with the same microphone, camera and screen, nothing being asked again. The caller offers it
at once; the person called asks for it, and says which connection ended (`restart` with `ended`, its number), so a
request heard twice, or one that crosses the caller's own new offer, makes one new connection and not two. The person
called knows a new connection by its number, and leaves an offer of an older one. For every other loss, new addresses
are all that is offered. How often this is done is in section 5c.

A connection that has ended is never offered new addresses, also when it never stood: Firefox says "connected" after
them and carries nothing. In a group another one takes its place at once the first time, then after 1, 2, 4 seconds and
so on, at most every 8 seconds, until one was heard for three seconds, and no more than ten times. So two pages that cannot
agree, or one changed by its user, do not make connections without end. What the other side makes anew is taken after
half of that time, and never refused for good, as they may have pressed "Try again". In a group, an offer that was
meant for the connection just closed is left without an answer: two Firefox pages would pair the old connection with the
new one, and stay silent for good.

In a group call the side whose connection ended starts that one pair over, as "Try again" on a tile does, and the
others go on. The connections are numbered (`gen`), so the other side takes the new one, also while an offer of its own
for the old one is under way; and when it still tries the old one, it has not heard of the new one, which is then
offered again.

When nothing comes from one person, this side offers (or asks for) new addresses, and says so again every three seconds
while no answer comes. If nobody at all is heard, the page's own socket may only look open, on the network that went:
it is opened anew once for each such silence.

A lift or a tunnel can swallow everything without the device saying that it is offline. A request sent meanwhile
hangs, waits ever longer between its own tries, and holds one of the few connections a browser keeps to one server. So
a lost call sends nothing (a call between two, one offer as it notices) until the app's own socket opens: it is opened
anew at the first try and then every 6 s, each time a new connection. When it opens, the page says at once that it is
there and offers new addresses, and gives up the requests that hang from before the socket closed: what is said next
would wait behind them. What it says after that can still go over a connection the browser kept from the network before
(Firefox tries each of them): until the vault was heard again, a request is given up and sent again after 1, 2 and 3
seconds. The first answer to an earlier request opens the socket at once too.

**A microphone that goes and comes.** When the microphone in use ends (unplugged, a headset switched off), the page
takes the browser's other one. If there is none, the others are shown that it is off. In a call between two the sound
line stays; in a group it stays open both ways too, also for somebody who joined without a microphone or meanwhile, so
a microphone that comes later goes onto the line of every pair without setting anything up. Pressing Unmute looks for
one; the page never opens a microphone by itself.

**A muted microphone and a camera that is off** stay so on every connection made anew, from its first packet: a muted
microphone is a track that gives silence, and no picture is put on the line. The page shows what it last knew of the
others, so somebody muted is not shown as speaking while their page has not said so again. In a group call it also holds
for whoever leaves and joins the same call again in that window, by whichever button: they come back muted if they were.
Whether the camera is on is then what the button pressed says.

**The relay's credential in a long call.** With the relay servers comes how long the credential lasts (`ice_seconds`).
The page asks for another one at half of that, and before a connection it makes when the time is over; the open
connections take it too.

**The end, said until it is heard.** Hanging up without a network told nobody, and the other side waited 75 s. The page
repeats the end of that call (`/end`, `/leave`, naming it) until the vault answers, for at most 80 s, and at once when
the device or the app's socket is back, also when the page is in another call by then. A new call to the same
person waits up to 3 s for it. A decline is repeated the same way.

**A press that hangs.** A network can swallow a request without ever failing it. The page gives a question (the
settings, the calls that ring) 5 s and a press (Accept, Join, starting a group call) 10 s, then goes on as if it had
failed: it says so, asks the vault which calls there are, and the call shows again with its buttons while it rings or
goes on. A join given up may have been heard, so its place is left. The notice of a group call on the device closes
once the join has succeeded. Answering a second call hangs up the first only after the vault was reached.

The page tells the vault that it is there at once when its connection is back, not at the next 15 s. The vault counts
75 s of silence before it ends a call, or a place in a group call: 45 s of trying, 15 s that the last word can be
older than the loss, and 15 s for a slow way back. Any less, and it would end a call that has just come back.

**The picture sent.** A camera's picture goes at no more than 480 lines on its short side, 0.8 Mbit/s and 24 frames
a second from a phone (a touch screen less than 600 points on its short side), and at no more than 720 lines,
1.5 Mbit/s and 30 from other devices, a tablet too (the lower limits were measured on a phone's upload). A picture sent
at more fills a slow upload and the sound waits behind it; within these, the browser need not lower it on its own. A
phone or tablet asks for its camera by height only, as one held upright gives an upright picture. A screen shown is
sent as the browser sends one, keeping its size.

**The voice in a stream of its own.** A browser keeps the sound and the picture of one stream in step: it holds the
sound until its picture can be shown. On a slow upload the picture waits to be sent, and the voice waited with it. So
each page sends its voice in a stream of its own (in a group call, to everyone), and gives up keeping the two in
step: the picture may show a little after its sound. Measured on a phone's upload, the camera within the phone's
limits, in one-minute calls (five on each setting at 0.8 Mbit/s, four at 0.5), a beep spoken every second or so and a
white square drawn on the picture as each was heard:

- at 0.8 Mbit/s, 60 ms and 2 % lost: the voice came 0.17 s late in the middle either way. With the picture in its
  stream, one beep in six came over 0.25 s late, up to 0.4 s: in one call in five the browser had not lowered the
  picture, its frames queued on the upload, and the voice waited behind them; in its own stream, none came over
  0.25 s (nine in ten under 0.21 s). The picture showed 0.11 s after its sound in the middle (nine in ten under
  0.17 s), against 0.05 s kept in step;
- at 0.5 Mbit/s, 80 ms and 5 % lost: no difference (the voice 0.20 s late either way, the picture 0.08 s after its
  sound): the picture is lowered to its smallest at once and holds nothing back;
- on a good connection: no difference (the voice under 0.1 s, the picture within a few hundredths of in step).

The square is drawn a few hundredths of a second after its sound is heard, so each of these offsets is that much too
large (the "kept in step" figure, which would be nothing, shows by how much). The voice keeps its own stream: a voice
held back is what people heard on a slow upload, and a picture about a twentieth of a second further behind its sound
there is the price. Put plainly: on a weak link, the voice can run about 0.1 s ahead of the picture.

## 3. Decisions, and why

| Question | Decision | Why |
|---|---|---|
| On by default? | No: calls are experimental, off until an administrator turns them on (`chat_calls_enabled`, Settings, Chats and rooms), on a new deployment and after an upgrade alike. | They have not yet been used across many networks; a call that cannot connect says little about why. |
| Audio first, or both? | Audio and video together, with showing a screen. | The connection is the same; video is one more channel. Building both at once sets the foundations once. |
| How many people? | Two, from a conversation between two people; at most six in a group conversation or a room's channel (a preview, section 5a). | In a group call each browser sends to each other one, which works for a few people. More need a media server (an SFU), which is its own piece of work. |
| Peer to peer or through a server? | Peer to peer, with a relay where the two cannot reach each other. | The fastest path, and the vault never holds the media. |
| A relay (TURN)? | Optional, off by default, a coturn container `dockvault.py setup` offers to run on the same host. | Without it calls work inside one network; across the internet many networks need it. It forwards packets it cannot read. |
| STUN from an outside provider? | None by default (`CALL_STUN_URLS` empty). | A public STUN server learns who calls whom and from where. The relay answers STUN itself. |
| Hide network addresses | An administrator's setting, off by default (`chat_call_relay_only`). | Peer to peer, each browser learns the other's network address, like any call app. Forcing the relay hides them at the cost of a little delay. |
| Ring time | 45 s, then missed. | What phones do. |
| Several tabs | Every tab rings; one answers; the others stop. The call lives in the tab that answered. | |
| A second call | Refused while one rings or goes on in the conversation, or while the caller is in a call or calling someone; a person in a call (or calling someone) is answered "busy" at once. Being rung is not being in a call: a person rung can be rung by someone else too (the cards stack) and can still call someone. Accepting an incoming call while in one hangs up the first in that tab; the server refuses the answer while another of the person's calls is still answered (another tab's). | So nobody can keep a person "busy" by ringing them over and over. |
| Ringing again after a decline | The caller's next call in that conversation waits 15 s. The person who declined may call back at once. | Stops a caller ringing again the moment they are declined. |
| Recording | None. | Nothing of a call's content ever reaches the server. |
| Quantum computers | The keys of a call use ML-KEM-1024 together with P-384 (section 5b). The encryption of the connection under it, which the browsers agree themselves, does not. | To read a recorded call later, somebody has to break both. The page chooses its own keys and cannot choose the browsers'. |

## 4. Security

- **Who may call**: a signed-in person who may use the chat (not a temporary credential, not an external account),
  while calls are on, only someone they may still message (the chat's reach rule), only in a conversation they are a
  member of. Anyone else is answered "no such call" for every step, the same as a call that does not exist.
- **One call at a time**: nobody is ever in two answered calls. Answering is refused while the person answering is
  in another answered call ("You are in another call") or is ringing someone else ("You are calling someone else"),
  and while the caller has meanwhile been answered by someone else ("They are in another call now"). Answering takes
  the per-person lock of both people, in a fixed order, so two answers racing in two tabs, or two people answering
  each other's calls at once, cannot both go through.
- **Only the tab in the call** ends an answered call: the hang-up names its tab, and another tab of the same person
  (or a request naming no tab) is refused. A call still ringing can be cancelled or declined from any of the person's
  tabs.
- **Video and screen off means no picture**: when the administrator turned off both video and showing a screen, the
  server refuses a session description that would send a picture (a video section with a port, or marked
  `bundle-only`, and a direction other than "receive only" or "inactive"), not only the page's buttons. A video
  section with two direction lines is refused as malformed, so a browser cannot be shown one and act on the other. With only one of them off, the picture channel
  stays (a screen is sent on it), and which of the two is sent is the browser's to keep. The same holds in group
  calls.
- **Setup messages** pass only while the call is answered, only from the tab in the call to the other side's tab.
  Each is rebuilt from the fields WebRTC writes (a session description that starts `v=0`, at most 32 KiB; a
  candidate that starts `candidate:`, with its media id and index), so nothing else a sender adds is passed on. The
  socket rebuilds every frame from its known fields too (`app/core/socket_frames.py`).
- **Rate limits** per account: 12 calls a minute, 900 setup messages a minute, 60 keep-alives a minute, 30 fetches
  of the call configuration or of a call's relay credential a minute. One call is started at a time per person
  (an advisory lock on PostgreSQL), so two tabs pressing call at once cannot both ring. Before those, the general
  API limit counts a signed-in request for its account (people behind one address do not share it) and any other by
  its address. Setup messages and keep-alives (two-person and group calls) have a class of their own there
  (`RATE_LIMIT_API_CALL`, 1000 a minute for each account): in the default class, at 100 a minute shared with every
  other request of the page, a six-person group call (each person negotiates with each other one, a few hundred
  messages a person in its first minute) was refused and never connected. Such a request without a valid sign-in is
  counted in the default class, by address, so the class gives no one without an account a larger budget.
- **The relay's credentials** are given only for a call: the caller receives one in the answer that starts the call,
  the person called fetches one for that call (`GET /chat/calls/{id}/ice`) when they accept, and only a party of a
  call still ringing or going on gets one. The page's general configuration (`GET /chat/calls/config`) carries the
  STUN address only. They follow the TURN REST scheme: the vault gives each person a name of an expiry time and
  their account id, and an HMAC-SHA1 of it under the secret it shares with the relay. The relay itself cannot tell
  one call from another: a credential given for a call stays usable until it expires, after the call too. The expiry is rounded to
  `CALL_TURN_TTL_SECONDS` (2 hours by default), so a credential is valid between one and two TTLs and keeps its name
  for a while: the relay's quota per name is then a quota per person, not per page load. The relay keeps no list of
  accounts, and a credential is useless after it expires. The page's configuration that carries it is never cached
  (`Cache-Control: no-store`).
- **The relay** never relays to private, loopback, link-local, multicast, documentation, NAT64 or reserved addresses
  (IPv4 and IPv6), nor to any address of the host's own interfaces (read when the relay starts: an address added
  later needs a restart of the relay), nor to `CALL_RELAY_EXTERNAL_IP`, the public address of a host behind a 1:1
  NAT (`dockvault.py setup` asks for it and offers what the relay's name resolves to), so it cannot be used to reach
  the host's own services or the network behind it. `CALL_RELAY_ALLOWED_PEERS` opens IPv4 ranges for a deployment
  used inside a private network; the host's own addresses are cut out of each range before it is allowed (an allowed
  range is checked before a denied one in the relay, so a range holding the host would otherwise reopen it), and an
  IPv6 range or anything that is not a range is logged and not used. An empty list of the host's addresses is logged
  as a warning. No range the relay is given has a bound at an unspecified address (0.0.0.0 or ::): coturn reads such
  a bound as open and matches the other family too (written `::-::1`, the IPv6 loopback refused every IPv4 peer).
  `tests/test_call_relay_docker.py` runs the file's configuration in the pinned image and checks a public peer of
  each family is relayed and the private ones refused. Browsers reach it over UDP or TCP on port 3478; toward the
  other browser it relays UDP only. It runs as an unprivileged user (nobody), with no new privileges and every
  capability dropped but the one to bind low ports, which the container must allow only because the image marks its
  program with it (without it the program does not start); as nobody it never holds it, so the port stays at 1024 or
  above. Its file system is read-only. Its secret is passed in the container's environment (readable by whoever can
  inspect the host's containers, as the vault's own secrets are) and written to a file in memory, never on a command
  line. Quotas: `CALL_RELAY_USER_QUOTA` relays per person at once (30), no more relays in all than the ports of its
  range (`CALL_RELAY_MIN_PORT` to `CALL_RELAY_MAX_PORT`, 200 by default), each at most 5 Mbit/s each way; a relay lives
  2 minutes unless the browser renews it (section 5a). Turning `CALL_RELAY` off in `.env` makes `dockvault.py` stop
  naming the relay's compose file, which leaves a running relay behind: remove it with `docker rm -f vault-call-relay`.
- **Two people both held to the relay** (both hide their network address): each one's peer is then the relay
  itself, at the address it makes its allocations on (behind a 1:1 NAT coturn reads a peer at
  `CALL_RELAY_EXTERNAL_IP` as that address), which the relay refuses as an address of the host (and, inside a private
  network, as a private range). Such a call connects only when `CALL_RELAY_OWN_ADDRESS` names that one address. The
  relay uses it only when it is the host's primary IPv4 address (the source address of its route toward the
  internet, asked of the routing table as the relay starts), and then makes its IPv4 allocations there and only there
  (`relay-ip`; without it, a browser that reached the relay at another of its addresses, or over IPv6 asking for an
  IPv4 relay, could get one elsewhere that the other side cannot reach): one address, never a range. Its IPv6
  allocations stay on the host's global IPv6 addresses. Any other address of the host (a Docker bridge's gateway, a second network's) is refused and logged: no call
  reaches the relay there, and allowing it would open what listens on it, such as services bound for containers
  only. Decided: a setting, empty in the compose file, so an upgrade opens nothing by itself; `dockvault.py setup`
  offers the host's primary IPv4 address (the one it sends from toward the internet, where browsers that reach the
  relay from outside reach it), shows first what listens for UDP there, and answers yes by default only when nothing
  but the relay takes UDP there, since hiding addresses does not work without it; when anything else does, or that
  cannot be read, the answer is no unless the operator says yes. An unattended setup leaves it off unless
  `--call-relay-own-address` names the address (or `auto`), and says so; named, it shows what listens there too. The threat it opens: anyone holding a relay
  credential (a person in a call, for a while after it) can send UDP from the relay to any port of that address: the
  relay's own listener and its connections (what such calls need), and whatever else of the host takes UDP there or on
  every address (a DNS resolver, an NTP or VPN server, mDNS, a DHCP client, a UDP port a container publishes). Those
  packets come from the host's own address, so a service that trusts its own host takes them as the host's, and the
  host firewall usually does not stop them: they arrive on the loopback interface, which host firewalls (ufw,
  firewalld, a hand-written INPUT chain) let through. TCP is
  never relayed (`no-tcp-relay`), no other address of the host or its network is opened, and the quotas and the
  5 Mbit/s cap still bound it. `python3 dockvault.py status` lists the UDP ports listening on that address (the relay's
  own named as such, yellow when anything else listens): the host's sockets there and the UDP ports running
  containers publish there (Docker forwards a packet the host sends to its own address to such a container even when
  no host socket shows it, as with its userland proxy off); a port another firewall rule forwards is not listed, and
  the line says so. Setup shows the same list before it asks. Status says in red when the relay does not use the
  address (not an address of the host, or not its primary one), as the relay decides it. An operator who finds a
  service there moves it off that address, leaves the setting empty, or drops what the relay's user sends to that
  address from its relay ports, except to those ports (so two relayed people still reach each other):
  `iptables -I OUTPUT -o lo -p udp -d <own address> -m owner --uid-owner 65534 --sport <min>:<max> ! --dport
  <min>:<max> -j DROP`, with the relay's range (checked in a network namespace: that packet is dropped, relay to
  relay and every other user's packets pass).
- **The page** may use the microphone, the camera and the screen, for itself only: `Permissions-Policy:
  microphone=(self), camera=(self), display-capture=(self)`; no frame of another origin may.
- **Privacy**: peer to peer, each browser learns the other's network address (the candidates it is told). Turn on
  "Hide network addresses in calls" (with the relay) to stop that. Each browser applies it to itself (it gathers and
  sends relay addresses only); the server does not inspect candidates for it. A group call's page reads the setting as
  the call begins, and the answers to its join and to each word that it is there carry it as it stands: a connection
  made after it is turned on goes through the relay, one made before keeps its way until it is set up again. A person who changes their own page can
  reveal their own address, never learn the other's: the other's page still sends only the relay's. The audit log records each call's end: the
  conversation, audio or video, how it ended and its length. The relay's container log records no session, no
  allocation and no amount at the level it runs at. It does record, as errors, two kinds of line (read from the
  relay's log): a peer it refused (`A peer IP <address> denied in the range: <range> ... (session <number>)`), which
  holds the address a browser asked to reach, often the other person's private network address since a browser asks
  for each address the other side offers, and a session number nothing else in the log ties to a person, but no
  account; and a credential it refused as wrong or expired (`credentials of user <name> ...`), which holds the
  credential's name and so the account's id. A peer refused as a loopback address, and a person past the quota, leave
  no line. Docker keeps that log within `DOCKER_LOG_MAX_SIZE` x `DOCKER_LOG_MAX_FILE` (50 MB by default) and deletes
  it with the container; see `docs/data-inventory.md`. With `KEEP_NO_ADDRESSES=true` in `.env` the relay's start script
  passes its output through a filter that writes `-` in the place of every address and every range, so both kinds of
  line stay, with their time, and name none.
- **What "encrypted between the people in this call" means.** Sound, pictures and a shared screen are sealed in the
  sender's browser and opened in the receiver's, with keys the vault, the relay and a media server never have. What
  they can see all the same: the vault knows who calls whom, when, for how long, whether it was with video and that
  somebody waits; the relay and the media server know the network addresses, how much is sent and when, from which it
  can be told who speaks. The public keys pass through the vault's server. Someone who controls it (or its Redis) and
  changes them on the way could put themselves in the middle of a call. The check by voice (section 5c) shows that:
  two people read eight digits to each other. The page itself comes from the server too, which is trusted to serve the
  right one, as for everything else the page encrypts.

## 5. Data

`chat_calls`: the conversation, the caller and the person called, audio or video, the state (ringing, active,
ended), how it ended (answered, missed, declined, cancelled, busy, failed), when it rang, was answered, was last heard
from and ended, and each side's tab name. Deleted with the conversation or either account, and by the retention job
with the chat's messages (`chat_retention_days`). Never the content. See `docs/data-inventory.md`.

`chat_group_calls` and `chat_group_call_participants`: a group call (its conversation, who started it, audio or
video, when it began and ended) and each person's place in it (their tab name, when they joined, came in
(empty while they wait outside: 5e), were last heard from and left, and, only while that tab shows its screen, since
when). Kept and deleted as `chat_calls`; a call
everyone left without a word (every place silent for ten minutes) is ended by the pruner on every pass (it deletes
nothing, so neither the chat's retention nor the hold switch stops it).

0.40.0 adds the three tables, made at its first start (new tables need no step of `_run_lightweight_migrations`, which
adds columns to tables that exist; a column added since to `chat_group_call_participants`, `sharing_at`, is added
there for a database an earlier build of 0.40.0 made; those of encrypted calls (5b) likewise). Going back to 0.39.1
needs no restore and no row in `data_requirements`: 0.39.1 serves no chats, so these rows are not read there and open
nothing again, and the database's own cascades remove a deleted account's or conversation's rows; a call left going on
is ended by the sweep once 0.40.0 or later runs again.

## 5a. Group calls (preview)

A preview in 0.40.0: the setting reads "Group calls (preview)", and the start buttons and the call's card carry a
"Preview" mark. Off by default (`chat_group_calls_enabled`, which needs calls on), and never offered in a personal
workspace. At most six people, in a group conversation or a room's channel. Without a media server (section 5e) each person
sends their sound and picture to every other person in the call, so a phone on mobile data, or any slow connection,
may struggle as the call grows. Each browser connects to each other one (a mesh): the one
who joins offers to each person already in the call, so for each two people exactly one side offers. A person holds
one place at a time, across two-person and group calls; a reload or another window moves the place there. The place
of someone removed from the conversation counts no more at once, and is ended by the next request that looks. A tab
says it is there every 15 s; a place silent for 75 s has left. No place is taken for silent for the time the server
could not hear the tabs: after a start, and when, having heard no tab for 30 s, it hears one that was silent as long
(its database away, its own network; a join, a leave from someone with no place left in the call, and a tab's word
that it is there from a tab with no place of its own in it (its place ended, or moved to another tab), speak for the
call's places; a start, or a leave from someone with a place, only for the person's own). Each tab has 75 s from then
to be heard again. A call that merely begins on a quiet vault is not taken for that.
While the store that keeps the request counts is away, a tab's word that it is there is refused but a leave goes
through: it ends only that tab's place (the others look silent, and are not swept by it), and the call only when no
place is left.
Left open: a start that is the first request after an outage of more than 75 s, before any tab of the call has said
it is there (within about 15 s), speaks only for its own person; it finds the call's places silent, ends the call and
begins a new one. The call's card shows nobody in it meanwhile, so a member who opens the conversation then is
offered Start, not Join. And someone in a call suspended, removed or demoted while that store has been away for more
than 75 s: taking them out looks at the whole call, whose places all look silent then, so it ends the call for
everyone (it needs an administrator to act during the outage). And on a vault where no tab has been heard for 30 s,
the server cannot tell an outage from people leaving without a word: a join through a card shown before the call's
places went silent, a word from a tab with no place of its own (its place ended as silent: a phone that slept), or a
leave from someone with no place left, is taken for the server hearing again. The places still silent then count 75 s
more (the card shows them, and their people look busy), and
nothing is ended as abandoned for 10 minutes. A member could do the same on purpose every 10 minutes; it takes a
quiet vault, and any tab heard from in the 30 s before stops it.

**Showing a screen.** One person at a time shows a screen, a window or a tab, while the administrator's "Showing a
screen in calls" is on; the server refuses it while that is off, and refuses any picture only while video and showing
a screen are both off. The browser asks which screen within the press (browsers ask only then), then the page tells
the server at once, in the tab's word that it is there (`POST /chat/group-calls/{id}/alive`, the request each tab
sends 10 to 15 s after its last one), which notes it on the person's place (`sharing_at`) under the call's locks, so
two people pressing at once cannot both show one: the second is told who shows theirs, and the screen they chose is
let go. The refusal is in the answer, whose status is that of any other such word. A page that already knows someone
shows one says so without asking which screen. Stop sends nothing of its own: the page stops capturing at once (the
others' pages learn it over the connections), and the tab's next word, at its time, says it shows none, so the server
lets the turn go within 15 s. Until then it refuses anyone else's begin; their page, which saw the share stop, says it
stopped a moment ago rather than asking which screen, until an answer to it says the turn is free. The share ends
with the place (Leave, the tab closed, moved to another tab, silent for 75 s, its person removed or suspended, the
call ended), when its person stops it, when the browser's own Stop ends the capture, and when the setting is turned off (the tab's next word
that it is there learns it); an ended place keeps no time a screen was shown from. A place taken up again after it
went silent shows no screen until its page asks again, so someone who began showing theirs meanwhile keeps their turn;
the time the server could not hear the tabs (an outage, a restart) is not counted, so a share goes on through it. A
place that does not count is ended before anyone else may begin, so two places are never both noted as showing a
screen; should two ever be, the later is kept, whichever tab is heard from first. A share is noted from when its
begin arrived, not from when it had the call's locks: a word that the tab shows none, read after the begin, ends it
if it arrived after the begin did, however long the begin waited.
Beginning is counted against the limits as a start or a join is (a refusal for them is in the answer too). Only the
people in the call are told who shows a screen.

Nothing records a screen shown, in a group call or between two. The picture goes over the browsers' own connection
(WebRTC, sealed by the page like everything else in the call; through the call relay where two cannot reach each
other), which the server never sees. No request tells a press of Share or Stop from a tab's other words that it is there: not its path,
not its status. And the vault writes no line for any such word it answers (2xx), on its output (`docker logs`) or in
its log-access copy, so its logs cannot show a share, nor when it began or ended; a word refused (4xx, 5xx) is written
as any refused request is, its status saying nothing of a screen. The route is named in one place,
`app/core/log_redaction.py` (`unlogged_request`), which both writers ask; its limits apply to it as to any request.
No audit row is written. A reverse proxy in front of the vault keeps a log of its own, from which someone may infer a
begin from timing; an operator who cares leaves that one path out of it, and out of the proxy's compression, which
would shrink the padding below (the README's production checklist says how).
The shipped setup has no proxy: the vault ends TLS itself. Little else is there to infer from: each word comes 10 to
15 s after the tab's last one, at a time drawn each time (so no fixed beat shows a word apart, and a Share is followed
by words like any other's), every word carries the same fields at the same size (padded), whatever it says, and every
answer says who shows a screen at one length (nobody is the nil id) and is one size whether or not it refuses a
begin (the refusal and a pad take a fixed size together); a Stop sends nothing. A Share is still a word
sent at once, sooner after the last than the others may be.
Between two, showing a screen only swaps the picture the browser sends, and the other side
learns it over the browsers' own connection: no request reaches the server at all. The server keeps only, while a
share goes on, since when, on the sharer's place, so one person at a time shows one. No setting keeps a record of
shares. Phones watch: the button is not shown
where the browser cannot capture a screen.

The screen takes the camera's place on each connection rather than going beside it, so each person still sends one
picture, and the camera (or nothing) goes back when the share ends. It is sent once to each other person, so it is
kept small: marked as detail (text stays sharp; the frame rate gives way first), at most 1280 wide, 5 frames a second
and 500 kbit/s to each other person, so a six-person call takes at most 2.5 Mbit/s of the sharer's upload.

Decided: every connection has a picture line open both ways from the start while pictures are allowed (video or
showing a screen on), with nothing on it until there is a camera or a screen, so someone who joined with sound only
sees a screen shown, and can show one, and a share only swaps what the line carries (`replaceTrack`). Offering again
on each connection when a share starts and stops would take up to five offer and answer exchanges through the server
each time, break the rule that one side of each pair offers (the sharer would offer to those who offered to them) and
let offers cross; an empty line costs a few lines of each session description and nothing on the network. The other
side of it: a connection made while video and showing a screen were both off has a line that only receives, and
nothing negotiates it again, so showing a screen turned on during such a call is refused there (leave and join
again), before the browser asks which screen, rather than captured for nobody; in calls between two alike (end the
call and call again: a call between two cannot be joined again).

Each person's tile shows how the connection with them is doing, and the call lowers what goes on a connection
while this side's upload or processor cannot keep up, as in calls between two (§1, §2): per connection, since in a
mesh one connection can struggle while the others do not.

The relay's quota is per person (the credential's name is the person's, for a while). Each connection takes one
relay allocation for each relay address offered (UDP and TCP) and each network the device uses, for the whole call,
whether or not the connection goes through the relay: a person in a call of n people holds (n - 1) × 2 × networks, a
call of n people takes n × (n - 1) × 2 × networks of the relay's ports. A six-person call: 10 a person on one network,
20 or more on a computer with two networks (or virtual adapters), 60 to 120 ports in all; a two-person call 4 to 8.
Measured on one network (`docs/resource-budgets.md`, Calls): 60 for six people and 12 for three, relayed or not; 4 for
a relayed two-person call and 2 or 3 for a direct one.
Closing a connection frees its allocations at once, and a page being closed or reloaded closes its connections first
(a group call's and a two-person call's alike); a page the browser keeps to go back to ends its call there too, so
shown again it has no microphone or camera left on. A tab that crashes, or whose last word is lost, frees nothing; its
allocations hold the quota until they expire, and a new allocation over the quota is refused (486) meanwhile. So the
relay grants 2 minutes at most (`max-allocate-lifetime=120`; browsers renew a minute before the end), not coturn's 10
minutes to an hour: a dead tab gives its relays back within 2 minutes, at the cost of a renewal a minute for each relay.

`CALL_RELAY_USER_QUOTA` (30 by default) holds a six-person call on one network (10), a reload during it (10 more) and
a two-person call; where devices have two networks an operator raises it (50 or so). The port range
(`CALL_RELAY_MIN_PORT` to `CALL_RELAY_MAX_PORT`, 49160 to 49359 by default) is also the relay's total quota: the
default 200 is 50 relayed two-person calls at once, or one six-person call and 35 two-person calls, on one network;
where devices have two networks, 25, or one six-person call and 10. The default stays at 200 because an
upgraded deployment's firewall opens those ports only; `dockvault.py setup` asks for the range
(`--call-relay-ports`), and `.env.example` gives the sum to size it. A value the relay cannot take (not whole
numbers, a range outside 1024 to 65535) is logged and the default used.

Decided against: a credential name of its own for each page load (the account and a random part). It would free a
reloaded tab's quota at once, but the quota would then be a quota per page load, and one account fetching
credentials (30 a minute) could take the whole range; the shorter lifetime keeps the quota per person.

What is in use: the relay's log records no allocation at the level it runs at (it would name the two addresses).
`python3 dockvault.py status` counts the relay's sockets in its range on the host instead (each is one allocation):
"N of its M relay ports in use now", yellow from three quarters.

## 5b. Encrypted calls: what the vault does

The vault carries the keys of calls that are sealed in the browsers themselves (`static/js/call_keys.js`,
`static/js/call_frames.worker.js`). What it does for them is here; it never needs to understand what it carries, and
holds no secret. What the page of a call between two does is section 5c, that of a group call section 5d, and that of
a group call through a media server section 5f.

**One version for a call.** A page says which version of the encryption it speaks when it starts, answers or joins
(`media` `{"v": 1}`), and the call keeps it. A page that says none is from before 0.42.1: it is refused in words that
say what to do, "This page is from before the update. Reload it, then call." (`call_keys.REQUIRED`). A call that began
before the update has no version. It goes on until its people hang up, and nobody new comes into it: a page that wants
to is told that everyone has to leave and start it again.

**What the keys are made of.** Each half of a pair's secret is sealed to the other tab with HPKE (RFC 9180) under a key
pair the tab made for this call only: ML-KEM-1024 together with P-384 (`MLKEM1024-P384`), HKDF with SHA-384 and
AES-256-GCM. The two halves, both public keys and both certificates make the connection's secret; a call through a
media server has one secret of its keeper instead, given to each tab through its pair. From a secret each line gets its
own keys, and every frame is sealed with AES-256-GCM as SFrame (RFC 9605) writes it. The numbers of the check come from
SHA-384 over what every page contributed. The registry has a suite for each of the four
(`dv-call-half-mlkem1024-p384-v1`, `dv-call-secret-sha384-gcm-v1`, `dv-call-frame-sframe-gcm-v1`,
`dv-call-check-sha384-v1`). A deployment that lists the suites it allows (`CRYPTO_ALLOWED_SUITES`) has calls only while
all of them, and the kind of key they use, are on the list; without one, calls are off and say why, and nothing weaker
takes their place.

**What passes.** Every message is checked for its form and its size and rebuilt from its own fields; one with any
other field is refused (`app/core/call_keys.py`). In a call between two the answer brings the caller's page the
other's public key (`answered`, and `peer_key` in the call for a page that missed it), and an offer and its answer
carry their halves of the connection's secret, or are refused. A window of the person rung says whether its browser
can take the call (`POST /chat/calls/{id}/can-take`): the caller's page is told, nothing is kept, and the ring goes
on, since a phone the ring woke may still take it. In a group call `POST /chat/group-calls/{id}/keys` passes a half to
one other tab, a sealed secret to each tab its own, and takes a tab's mark of the secret it holds. The vault says who
each message is from.

**The numbered list** (`app/core/call_list.py`). The people of a group call are a list: each person's id,
the name shown (as it was when they joined, at most 100 characters) and the name of their tab's key, a hash of it that
the vault works out itself. Every change of it (a join, a leave, a place found silent, someone taken out, an account
deleted, another window, another keeper) has the next number and is told once to everyone in the call (`change`);
several found by one request are one change. A page that missed one reads the list (`GET
/chat/group-calls/{id}/keys`), whose number and people are of the same moment. A tab that was silent for less than 75
s, or while the server itself could not hear the tabs, changes nothing.

**Who makes the secret.** In a call through a media server one page, the keeper, makes the secret of each list and
seals it for the others, and one stands next in line. They stay until they leave, move to another window or are passed
over. The order for a new one: who confirmed the last secret, then who has not yet, then who was passed over (the
longest ago first), then who has not been heard from for 35 s, last whose page says it has stopped; the longest in the
call first in each. A keeper or next of the last two kinds is replaced as soon as somebody else can do it (a keeper
only silent, once it owes a secret). A page stops when the vault was out of its reach for 75 s: it throws its secret
away and waits for its person. It keeps its place meanwhile, since a call ends with its last one. A next that has not
confirmed a secret 5 s after the keeper did (a phone asleep) is replaced, if somebody else has. A page without the
secret says so; the keeper is replaced

- on one page's word, when the keeper sent nothing for 2 s after a change (5 s while it is making a secret with
  someone);
- on two pages' word, when it did send;
- on one page's word alone once in 30 s in the whole call, and never twice for such words within 2 s. A next in line
  that asks alone does not become keeper by it while somebody else holds the secret.

A keeper that sends is changed ever more slowly: 2.5 s after the change before, then 5, 10 and so on, until a minute
went by without one. A page that has changed two such keepers and still has no secret is itself the cause: it is told
so, and counts no more until it holds the right one. Neither holds while most of the call is without a secret. A silent
keeper has none of this protection, so a call where several people's phones sleep is not kept waiting.

A page whose mark is not the keeper's is out of step: everyone is told, and the keeper is replaced once for it. The
page says its mark again until it is in step, since the first may have come too soon for another keeper. Out of step
under two keepers it is itself the cause, and nobody is replaced for it again. When more than half of the others,
and two at least, hold something else than the keeper, it is the keeper that is replaced.

Counted from the first change the keeper has not answered, not from the last one: while people join one after another
a silent keeper would otherwise never be found. And a secret may be for any list since the keeper was named, not the
newest only, or none would arrive in time then.

**Between the browsers.** Without a media server (today: always) the same list is numbered, with no keeper, and each
newcomer's public key goes round with the change. `group_calls.fall_back` turns a call from one way to the other, as
one change for everyone and for good; section 5e says when, and what asks.

**The check that nobody is in the middle.** The vault numbers its rounds and passes the steps on; it keeps no result.
A press while a round runs (10 s) joins it, unless the page says that this round is over there (`after`), and a round
ends with the list it was begun on. In a group call of at most six; each person begins five in one call, and leaving
and joining again begins no new count. In a call between two, 30 in all. Somebody in the call can keep a check from
finishing (they come and go, or begin one after another): then nobody counts as checked.

**Limits.** Messages about keys count with a call's other messages (900 a minute for each account). What goes from one
page to many has a limit of its own: 60 steps of the check and 120 messages with secrets for more than five people.

**Locks.** Everything that changes the list holds the call's row (a join, a leave and a sweep also the conversation's,
as before); reading it holds the row against changes only. Fifty pages confirming a secret do not hold up the
conversation.

**What is kept.** On the call: its version, its number and way, the count of checks; while it goes on also the names
of the keys last told, the keeper and the next, and when each last did what is above. On a person's place, only while
they hold it: the public key and its name, the name shown, the mark of the secret they confirmed (it says nothing of
the secret) and whether they are out of step; until the call ends, how many checks they began. In a call between two:
the answering tab's public key while the call goes on. All of it is cleared with the place or the call, so an ended
call's row says no more than before; the pruner clears what a call left by both its browsers, or one ended under an
older release, still holds. No secret, no sealed message and no result of a check is ever stored or logged.

## 5c. Encrypted calls between two: what the page does

`static/js/calls.js` makes no other call. The cryptography its keys need is `window.CallPrimitives`
(`static/js/call_primitives.js`), asked for in one place (`primitives()` in `static/js/call_crypto.js`). It computes
nothing itself: it asks the providers that the vaults' own keys use
([Crypto providers](vault-crypto-providers.md)), with a set of them that no other script of the page can reach.

**Loaded at the first call**, not at sign-in: the library with ML-KEM is fetched when a person first presses Call or is
first rung, and everything a call computes with checks itself against published answers once. A page that has not
passed that makes no call, asks for no microphone and says why: "A part of this page could not be loaded. Check your
connection and try again. If that does not help, reload the page.", "This does not work in this browser. ..." when a
check failed, or "Calls cannot start: a file is missing. Tell your administrator." when a file of the page itself is not
there. A page that is rung shows the same words in place of Accept, and the call rings on in the person's other
windows. A library that did not arrive is asked for again at the next call; what failed its check stays off until the
page is reloaded.

**Nothing leaves before it is sealed.** The connection is made with one line of sound, one of pictures and one of data,
in this order, all empty. Each sender and receiver gets the frame worker at once. A track goes on a sender through one
function (`Link.put`), and only when the worker is on it, both browsers' texts stand, and the worker has the secret. A
text with anything else in it (another line, another codec, a picture sent several times over) is refused before the
browser sees it, the first one and every later one. In Chromium the browser itself sends nothing on a line without a
transform (`encodedInsertableStreams`), a second net under the first. The line that offers a header with the loudness
of each packet of sound (`ssrc-audio-level`, and `csrc-audio-level`) is taken out of every text before the browser gets
it, on both sides: such a header is outside the seal and outside the connection's own encryption. Lines about codecs
that the text does not list are taken out too: Firefox (seen in 153) writes them and Chromium takes no such text. The
worker is a file of its own whose policy lets it load nothing and reach nobody (`default-src 'none'`).

**The keys.** The caller's page waits for the answer, which brings the other page's public key, and sends its offer
with its own key and its half of the secret; the answer brings the other half. Each half is bound to both certificates,
so one put in on the way opens nothing. A connection has a certificate and a number of its own. On another network the
same connection goes on with the same keys, the same half is sent again, and the counters go on. When what arrives does
not open for four seconds, or the browser says that the connection's own encryption has ended (Firefox can do so on
the way to another network, section 2), or the other side answers one offer twice, the caller begins a new connection
with new keys, no more often than every four seconds. The person called asks for it and says which connection ended, so
one new connection is enough. After five in a row that did not work the call
ends as one that was changed on the way; a connection that stood for four seconds and opens what comes is no failure,
also when nobody has a microphone, and after another network the count begins again. An offer that nobody
answers is said again, the same one with the same half. An answer to an offer that was replaced meanwhile may still
come on a slow network and fits no more: one for each such offer is left alone, and is not said to be a change on the
way.

**When something is wrong**, the tracks come off first, then the call ends, and the page says why until it is closed:

| What | Said |
|---|---|
| A key or a half is missing | "Ben's page has a problem. Ask them to reload it, then call again." |
| A text was changed; or another key or certificate was put in before anything flowed, and nothing right came within 5 s | "The connection to Ben was changed on the way. Call again." |
| The worker did not load, broke, or gave no sign of life twice (asked every 2 s); a track that is wanted is not on its way after four such times, or the browser did not say for as long what it sent; pictures waited to be sealed at four such times in a row; or for ten seconds the counts never showed that nothing went past the worker | "The call stopped on this device. Join again." |
| The browser sent more pictures than came to the worker, or more sound than it sealed | "The call ended: somebody outside it could have heard a part of it. Call again." |

At the end of a call the worker is told so first: it drops every key at once and lets nothing more through, also what it
was working on. The page ends the worker itself a second after the connections are closed. Leaving the media server may
take up to a second, and that is waited for. Cut off while the browser still hands it frames, Firefox (seen in 153) now
and then wrote an error of its own into the page's log.

The counts are compared every two seconds for as long as the call lasts, as totals, so one frame in many that went past
the worker is found too. Frames the worker sealed and the browser then threw away (a network that is gone) leave room in
the totals: as many frames could go past the worker before it shows. So do single pictures in Chromium as the camera
and the screen change places, or the camera goes off and on: it does not count each one that came to the worker then.
After five changes to the screen and back there was room for five or six. So one picture that goes past the worker
after a screen was shown is mostly not found there. Firefox counts them all.

*What is never compared.* A connection's numbers are not looked at once more as it is closed: what went past the worker
in the last seconds before somebody leaves, or before a new connection takes the place of this one, is not found. Two
and a half seconds before was too late in every trial, three and a half was enough for a picture.

*Pictures.* Firefox and Chromium count a picture as sent when it was made, before the worker has it. A device that is
slow at sealing has some on their way at every moment, and that is no alarm. So the browser's number is held against
the pictures that came to the worker, counted as each one comes and before anything is done with it. The worker is asked
in the same moment as the browser, and answers after all that had come before the question, however slow it is. When the
browser had counted no more than had come by then, nothing went past the worker. Otherwise there is a doubt, and the
page looks again after 150 ms, and so on: at eight looks at which more was sent than has come even once the browser's
answer is there, the call ends with the alarm; when the numbers still do not fit after ten seconds and four looks at
least, it ends as one that stopped on this device. Chromium gives the same numbers again for 50 ms, whoever asks, so a
look asks until the browser has counted anew. With nothing past the worker, and four other programs on the same
processor core, at most one look in 25 left a doubt, and never two in a row.

*Sound.* The browser counts it after the worker let it out. More than the worker sealed is therefore wrong at the first
look, but a little can hide behind sealed sound that the browser has not counted yet. Every look that shows it counts,
also with others between them, until a hundred in a row have fitted; at eight the call ends.

*How long it takes* (measured with Firefox 153 and Chromium 151). One picture past the worker: under five seconds, also
on a device that seals more slowly than its camera makes pictures, and with four other programs on the same core; up
to eight where the worker's whole thread stands still for nine tenths of a second again and again;
21 seconds at the most, when every answer needs almost the time after which the page no longer waits for it. Sound:
five seconds, and up to 15 with four other programs on the same core. Where a slow device seals pictures for three
quarters of the time or more, five frames of sound (a tenth of a second) took up to 15 seconds and a single one up to
30; there is no upper limit then, and with nine tenths of the time up to three frames were not found in Chromium.

*A line of pictures that ends* (the camera off in a call through the media server, a line that changes its direction).
The browser throws away what it had made and not handed to the worker yet, and has counted it. So the track comes off
first, and the line ends once nothing new came for half a second and the numbers are the same: some seconds on a very
slow device, and two seconds for a line with fewer than five pictures, because the first ones take the browser longest.
After eight seconds without that the call ends as one that stopped on this device.
The track stays off such a line until the line is to send again: put back on a moment before the line has ended, it has
Firefox make one more picture, which is counted and thrown away, and the call would end with the alarm.

*A device that is too slow.* When pictures that came before the last time still wait to be sealed, four times in a row,
or the worker's thread gives no answer twice, the call ends as one that stopped on this device, and never with the
alarm. One standstill of up to six seconds of the sealing alone, or of up to two and a half of the whole thread, ends
nothing: the pictures are late, and then go on.

An answer of the worker that does not come in time does not leave somebody unheard: every two seconds the page goes on
with whatever is wanted and does not stand yet.

**Which browsers.** Chrome and Edge from 141, Firefox from 142, Safari from 15.4; the page asks the browser itself for
what it needs, not for its name (but for Firefox before 142, which could freeze a call). One without it places no call
and offers no Accept, and says so on both sides. A page from before the update cannot call: its press on a call button
rings nobody, and it reads what to do. When it presses Accept, the call ends on both sides, and each is told which of
the two pages has to be reloaded.

**What it says about itself** (`static/js/call_sign.js`). "Encrypted between the people in this call" only while the
tracks go through the worker with a secret, and once this connection has been up: the other side has then taken this
side's text with the right certificate. A gap of the same connection does not take it away; a new connection begins
anew. Beside it stands "Not checked" until this person checked. What arrives is shown as a camera or a screen by what
its seal says, not by a message beside it. Nothing says that a call is secure.

**Check this call.** Each page shows two numbers of eight digits, one for each person. Each reads their own aloud and
presses Same or Different for what they hear. Only one's own ears count: what the other pressed is shown as what they
say. The buttons wait three seconds after a number changed; the first "Different" asks to have it read again, another
one, also in a later round, says that somebody may be listening, and that stays on the screen for as long as this tab
is in the call, whatever is read later. While numbers wait for an answer, the button only shows them again; new ones
that the other person asked for in the meantime are said to be new. A key that was heard stays checked when a new round
begins. A round whose people are not exactly these two, under the names this page shows, gives no number.

## 5d. Encrypted group calls: what the page does

`static/js/group_calls.js` makes no other call, and asks for the same as a call between two before it takes a place or a
microphone (section 5c). The keys' side is `static/js/group_call_crypto.js`; what is said about it, and the check, is
`static/js/group_call_sign.js`.

**One connection for each pair**, as in 5a, each with everything section 5c says of one: its own certificate, number
and secret, the same three lines and no other, the worker on both directions before a track goes on, and texts looked
at before the browser gets them. One worker serves all connections of a tab. A vault that
leaves the encryption out of its answer gets "reload the page", and nothing is sent.

**The list decides who is there** (`static/js/call_list.js`). A page takes the changes in the order of their numbers and
reads the whole list when one is missing or does not fit. Whoever is on it is on the screen, connected or not, under the
name on it; whoever is not gets no connection, no tile and no sound, whatever else the vault says. A key that is not the
one its name on the list stands for ends the connection to that person. A list that keeps not fitting (this tab not on
it, one name twice) ends the call on this device.

**Who offers.** Whoever joins offers to each person already there. When two offers cross, the one of the larger user id
stands; if it has not come 2 s later, it is made again. On another network the connection goes on with the same keys;
where the browser says that the connection's own encryption has ended there (5c), that side offers a new one, whoever
offered before, and offers it again every three seconds while no answer comes, as an offer may be lost with the network.
A page looks for that once a second itself, should the browser not say it. How often is bounded as in 5c, for each
person apart, and only the connection to them ends; a pair that was never up is made anew ever later, and ten times at
most. When nothing comes from one person, new
addresses are offered or asked for in the same way: at once, and again every three seconds until an answer comes. If
nobody at all is heard, the page's own socket may only look open, on the network that went: it is opened anew once for
each such silence. A text that was changed, a half that is missing or something that does not open ends or renews only
the connection to that person, and their tile says so:

| What | Said on the tile |
|---|---|
| Nothing of theirs opens for longer than a new connection takes | "Can't hear tom yet" |
| A key or a half is missing | "tom's page has a problem. Ask them to reload it, then try again." |
| A text was changed | "The connection to tom was changed on the way. Try again." |

When the worker breaks or the counts do not fit, this tab leaves the call and says why.

**Who leaves** has their connection closed and its secret forgotten on every page at once, before the list says so too.
Each pair has its own secret, so nobody else needs a new one: whoever goes on listening after leaving can open nothing
sent from then on.

**The vault out of reach.** With three people or more a page would not learn that somebody was taken out. So it stops
after 75 s without an answer and says so. With two it goes on, as a call between two does. A page that slept asks first
and has 5 s for the answer.

**What it says about itself.** One line above the tiles, never over them: "Encrypted between the people in this call"
while tracks go through the worker with a secret over a connection that has been up, with "Not checked" until this
person checked. Once a number was different the line no longer says encrypted, for as long as this tab is in the call.

**Check this call.** One number of eight digits for each person, on their tile. Each reads their own aloud, and the
others press Same or Different on that person's tile. The call counts as checked for a person once they heard the number
of everybody else. Somebody who joins, or comes back from another window, was not heard, so the call is unchecked again
until they are; the others stay checked. No number is shown while a pair of this page is not connected, when somebody
came or left during the check, or when a page did not take part or sent something that does not fit (it is named).
While the numbers are shown each tile is as high as its number and buttons need, and the tiles scroll where a window is
too small for them. What others pressed is shown as what they say. A page knows only its own connections, so two others
who cannot connect to each other do not keep it from a check.

**What it costs.** Six people are the most between browsers, as in 5a: every page seals what it sends five times and
opens what five people send.

## 5e. Group calls through a media server: what the vault does

A media server (LiveKit) takes each person's sound and picture once and passes it on, so a call can hold more than six
people and costs each of them one upload. What the page does is section 5f. It is off by default. It runs beside
the vault (`CALL_MEDIA=on`, `deploy/docker-compose.media-server.yml`), or elsewhere: named in `.env`
(`CALL_MEDIA_URL`), or entered by an administrator under Settings, Chats and rooms. Where it runs elsewhere, keep
LiveKit current and let only the vault reach its control port; browsers speak to it only through the vault (below), so
people need the media ports, never the control port.

**What it can and cannot see.** The browsers encrypt every frame (section 5b), so it passes on sound and pictures it
cannot open. Whoever runs it can see that a call takes place, how many people are in it and when each comes and goes;
each person's network address and which family of browser they use; who sends sound, a picture or a screen and when
they mute themselves; the size and time of every packet, from which it can be told who speaks and when. It gets no
name, username, email address or chat title: a call's room and each tab have random names, new for each call.

**Signalling goes through the vault** (`app/api/media_passage_router.py`, `app/core/media_passage.py`). A browser never
talks to the media server's control port and never holds a ticket for it. It opens a WebSocket to the vault, which
checks the session and the tab's place in the call, makes a ticket valid for a minute, opens the connection to the
media server itself and passes the messages on. It is not a pipe: only the kinds of message the page needs go
through, a new track must carry the mark that its frames are encrypted, and the browser has a largest message and a
pace. When somebody is taken out of the call, or their session ends, their connection ends with it and they are
removed at the media server. Only sound and pictures go straight to it, over one UDP port or, where that is blocked,
one TCP port.

**How often a connection may be opened** is counted for each session (20 a minute) and each account (60), and very
loosely for an address, since an office shares one. Which of these counts is decided from the session's signature,
before anything is asked of the database.

**When a call takes this way.** Every group call that starts while the deployment has a media server and it
answers; asked once, as the call starts. Any other goes between the browsers and holds six. How many people one through
the media server holds is a setting (2 to 50, 10 by default).

**Waiting outside.** Nobody is shown a call they cannot hear yet. A page that can wait says so (`waits`) when it starts
or joins a call that goes this way, and gets a place outside: it is not on the numbered list, so nobody's page gives it
a key and it cannot hear, whatever it claims; its ticket lets it send and not receive, so that it cannot tell from the
packets who speaks either. It connects, and says that it is ready (`POST /chat/group-calls/{id}/enter`). Then the person
is in: one numbered change, "joined" in the history, and the vault lets them receive over the connection they have. The
others are rung when the first person is in, not when they press, and the history of a call nobody ever got into stays
empty. Until somebody is in, only the people in the call learn that they wait (`waiting`, and `joining` in the call as
those inside read it). Pressing in another window waits there, and the place in the window before stays until the new
one goes in.

- *The place is kept*, also in a full call, for 60 seconds, however often the tab is heard from. A person has one, and
  counts as "in a call" from the press. When three in a row ran out, the next is given 60 seconds after the last;
  leaving before that, trying again and a reload do not count.
- *How the two are told apart:* the column `inside_at` of the place. Whoever writes nothing there is in, by the column's
  own default: a page that does not say that it waits, a place from before the column, and an earlier release beside
  this one, which does not know it. Only the start or join of a page that waits writes an empty one, on purpose. An
  earlier release counts somebody who waits at that moment as in the call until their tab is silent for 75 seconds.
- *Between the browsers* the list is what lets two pages connect. There a person is on it at the press, and their page
  shows the waiting view until it hears the others.

**Keeping small calls direct** is a setting, off by default. With it such a call starts between the browsers and moves
to the media server when a seventh person comes in, once, and stays there when people leave again. The seventh waits
outside until their own connection to the media server stands, so one whose network blocks it moves nobody. The vault
asks the media server before it takes any lock; when that does not answer, the seventh is told that the call is full,
and why. The move is one numbered change, the same one that brings the seventh in, and it names the keeper and the
next. From then on the vault passes no setup messages between browsers any more; connections that stand need none, so
the pages can keep them until the first sound through the media server.

**When the media server is gone.** A page that hears nothing asks the vault (`POST .../media/silent`), which asks the
media server. While that answers, the page connects again; when it does not, within a second, the call moves back to
the browsers for everyone and for good, as one numbered change of the list (section 5b). That way holds six people:
a call with more waits for the media server instead. The vault keeps when that was (`fell_at`), so that a media server
that comes and goes does not move a call up and down: a seventh person is told that it stays at six, and why.

**When the vault restarts,** the call is heard through: sound and pictures do not pass the vault. The pages connect
again when it is back and keep their connection to the media server. The vault then follows every room it still has
in its records: whoever is no longer in the call is taken out there, and the room of a call that is over is closed.

**One that runs elsewhere** (`app/core/media_elsewhere.py`). Address, API key and secret are one entry. The secret is
sealed (`vault-sealed-secret-v1.md`, 2.9), is never shown, and stays with its address and key: another one asks for the
secret again, so a saved secret is never sent to another server. The connection is always encrypted and the
certificate checked for the name entered. No redirect is followed and no proxy taken from the environment. An address
entered on the page must lead to a public one, looked at where the connection is made; one inside the own network can
only be named in `.env`, and then the page shows it and changes nothing. When the entry changes, open connections to
the one before end and the pages come back through the new one.

**The address browsers get.** The media server gives them one address, `CALL_MEDIA_ADDRESS`, and it asks no outside
service for it. People in the same network as the server may not get through at a public address, since many routers
do not send it back inside. With `CALL_MEDIA_INNER_ADDRESS` the vault adds that one to what it passes on, as a second
way in; everybody in the call can then see it.

**Test** (`app/core/media_check.py`) does what a call does: it asks whether the media server answers, opens a room with
a random name, connects to it and reads which addresses it gives out, and says when one works only inside its own
network or is not where the vault's name points to. Whether sound comes through to a person only their browser can
tell.

**What is kept.** On the call, the room's random name until the media server has closed the room, and when the call had
to leave that server. The media server that comes with the vault logs errors only.

## 5f. Group calls through a media server: what the page does

The list says which way the call takes, and the page follows it. `static/js/media_room.js` is the connection to the
media server, `static/js/call_secret.js` the call's one secret, `static/js/group_call_crypto.js` moves the call from
one way to the other. LiveKit's client (`static/js/vendor/livekit`) is loaded when a call first needs it.

**On the way in** (`static/js/call_waiting.js`). From the press a person sees their own picture with their microphone
and camera to turn off, who is in the call, and one line that says how it goes; the call itself comes once they hear
somebody. The page takes the microphone, gets its place outside (section 5e), connects both ways, and says that it is
ready. It then waits for the call's newest secret, without which it never goes in, and for the first sound that opens:
not when it is told that everybody is muted, and three seconds at most, since somebody may just be silent. After eight
seconds without a connection the line says that it takes long, after twenty that the network does not let the call
through, with "Try again"; the page goes on trying meanwhile, and gives up just before the vault does, at 58 seconds.
Whatever ends the attempt turns the microphone and the camera off, and says why until that is read. An answer the vault
gave while the page was outside never counts once it is in.

Between the browsers the same view stands until everybody is heard. Somebody not reached after eight seconds is named,
with "Go in without" them and "Keep waiting"; after twenty the page goes in anyway and their tile says how it is.

For those inside, whoever comes is a line beside the call's time ("Ben is joining"), and has a tile once their sound
opens or their page says that they are muted, or after three seconds.

**One secret for the call** instead of one for each pair (section 5b). The keeper named in the list makes a new one for
each list and sends it to each of the others, sealed for them alone. A page opens a stream with the keys of the person
the media server names for it, so a wrong name opens nothing.

**When a new secret is used.** Everybody still seals with the one before for a moment, so that whoever has no new one
yet goes on hearing the others: 0.3 s after somebody left, one second when people only came. Whoever came holds only
the new one, so that second was the longest part of their wait. It ends sooner when everybody has the secret. Each page
says so once its worker has it (its mark, section 5b). At the last of these words the vault asks whether everybody on
the list holds the secret of the newest number, and tells the pages (`held`), and each uses it from then on. One page
that says nothing, because it sleeps or is out of step, and it is the second again. After a leave the 0.3 s stay.

A vault that says `held` when it is not so makes people miss sound, those who have no new secret yet and at most until
it arrives; one that never says it makes them wait the second. It can do as much by passing nothing on. It learns no
secret by it, brings no older one back into use, and lets nobody hear who could not: only a secret the page has already
taken for the list it shows is used sooner.

**Nothing leaves unsealed.** The worker is on each sender in the moment LiveKit's client makes it, before anything is
negotiated, and on each receiver as it appears. LiveKit's own encryption is not used. A sender nobody can name sends
nothing, one that lost the worker ends the call on this device, and so does a room LiveKit does not mark as encrypted.

**Who is there** is the list's word, never the media server's. A stream of somebody who is not on it is not asked for,
not opened and not shown.

**The microphone and the camera are the person's.** LiveKit's client turns a track on by itself when it takes one, or
puts one in another's place. The page does not let it: a track is on only while the person has it on.

**What is received.** Everybody's sound, and at most nine pictures: a screen first, then whoever spoke last. Whoever
shows a screen is not asked for a camera besides. The others are shown by name.

**Moving.** To the media server: the direct connections go on until the first sound or picture has come through it, at
most five seconds. Back to the browsers: the way through the media server ends first, on each device at once, and new
direct connections are made with new secrets.

**When nothing arrives** for a second and a half while somebody's microphone is on, the page asks the vault, and again
every five seconds. No page decides alone that the media server is gone. The connection is shown as lost after four
seconds without an answer that it is alive; when it is alive and still nothing comes for ten, the page says that no
sound arrives and offers to join again. A room lost for another reason is entered again after one, two, four and then
every five seconds, each up to half shorter or longer, so that a full call does not come back all at once. A call of
more than six people waits like this for a media server that is gone, and goes on by itself when it is back: the page
gives up only 45 seconds after the vault last said so. A page that never reaches the media server says so in the same
way, also alone in the call, and leaves after 45 seconds.

**On another network** the call goes on where it was. LiveKit's client cannot be told of the change. By itself it
notices only that its line to the vault has been quiet, after 12 to 15 seconds, and nobody heard the person until then.
So the page keeps hold of that line and closes it (`moved` in `static/js/media_room.js`). The client opens another at
once and looks for a new way over the same connections: the place in the room, the senders and the keys stay, a frame's
number goes on counting, muted stays muted and a shared screen goes on. Nobody sees the person leave, and the others go
on hearing each other. The passage of the line before ends by itself; both belong to the same person in the same room.

The line is closed only when the sound has stopped for 0.2 s after the browser's word, so that a second network beside
the one in use changes nothing. After that the client has a second before its new line may be closed too, and it is done
ten times a minute at most, below the twenty passages the vault opens for one session in that time.

Often the browser says nothing: Firefox on Linux never does, and Chromium only when there was no network at all for a
moment. Then the page finds out by itself. The media server answers about twice a second to the sound that each page
sends, also of a microphone that is off, since that sends silence. When no sound of others has arrived for one and a
half seconds and no answer either, the page asks the vault, and closes the line, once for each silence, when the vault
says that the media server is alive and 0.2 s later still nothing has come, or when the vault has not answered for
1.25 s. A media server or a whole small server that stands still for a moment is left to go on by itself, since a new
line in the middle of that often took a Chromium's own sound away for another two and a half seconds; a Firefox closes
it at once, since a new line costs it next to nothing and its question would go out over the lost connection.

A page that hears nobody, since everybody else is muted, knows of the silence only by the answers. The last of them may
be 0.7 s old when the media server stands still, so that page asks half a second later. Else the vault, which waits one
second for the media server, takes one that stands still for two seconds for one that is gone, and a call of up to six
then goes on between the browsers for good.

Only when the client is back on a new line and that has brought no sound for five seconds the line is closed once more.
Such a silence goes on over the new line: where the vault is reached and the media server is not, the page says that no
sound comes. While the answers come it is the only other person who is gone, and nothing is done: in a meeting where one
speaks and all others listen, nobody else opens a new line because the speaker did. Only a page whose microphone was
unplugged during the call sends no sound at all. It waits for the browser's word, or for the client.

**How long it is silent** for the person who changes networks, and in brackets the longest (three people on Linux, the
network before gone at once, ten changes for each case, nobody telling the page more than the browser does):

| The change | Chromium | Firefox |
|---|---|---|
| to another adapter | 2.1 s (2.5) | 1.9 s (2.2) |
| to another address on the same one | 0.6 s (1.6) | 2.0 s (2.1) |
| to a network that translates addresses | 2.4 s (2.7) | 1.8 s (2.2) |
| from such a network to one that does not | 2.1 s (2.4) | 1.9 s (2.5) |

The others miss that person for about as long, also one who speaks while everybody else is muted; but for 3.3 s (3.7)
when a Chromium comes behind a router that translates addresses. A Firefox that is told of the change comes back within
1.0 s (1.4). It does not help Chromium to be told, since its own connection looks for another network only after two
seconds. On a slow network, 0.6 s there and back, a Chromium is silent for about 5.8 s (6.1), since the vault's word
takes its time there too. Where 5 % of all packets were lost each way no line was closed without need; at 20 % it was up
to three times a minute. Windows, macOS, phones and Safari were not measured.

**When what a page sends is refused** by the media server it tries again after one, two, four and then every five
seconds, and says so after the third time. Joining again, after this or anything else that ended the call on one
device, never turns on a microphone or a camera that was off.

**Check this call** is for up to six people, whichever way the call takes. With more it says that the call is too large
to check: the encryption is the same, but nobody can tell by it that the vault passed on the right keys.

**What was tried**: real browsers (Chromium and Firefox) on one computer, up to 16 in one call. WebKit on Linux has no
way to put a worker on a line, so Safari was not tried.

## 6. Not built, and why

- **Group calls beyond six without a media server**: between browsers each picture is sent once to each other person, so
  it stays small (320x180, 15 frames a second; a screen at most 1280 wide, 5 frames a second); larger calls need a
  media server (sections 5e and 5f). While a deployment's media server is down, calls of up to six go between the
  browsers, and larger ones cannot be held until it is back.
- **Keys that belong to a person.** A tab makes its key pair for one call and forgets it; nothing says in the
  cryptography whose tab it is. The check by voice says it. Binding the keys to a key of the person would make the check
  unnecessary between people who once made sure of each other.
- **ML-KEM in the connection under it.** WebRTC's own keys are agreed by the browsers (DTLS), and a page cannot choose
  them. The page's own encryption (section 5b) has ML-KEM-1024 and P-384 in its keys and does not depend on it.
- **Calls from the floating chat window**: the buttons are in the Chats page's header; the call itself already floats.
- **Calling someone in a call** waits for nothing (they are "busy"); call waiting may come later.
- **TURN over TLS** (port 443, for networks that let only https out): browsers reach the relay over UDP and TCP
  3478; adding TLS needs a certificate for the relay's name.
- **Noise cancellation beyond the browser's own**, background blur, captions, recording: not planned.
