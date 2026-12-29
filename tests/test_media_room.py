"""One page's room at the media server (static/js/media_room.js), run in Node with everything around it pretended
(tests/js/media_room_alone.js).

- Only who is on the vault's list is asked for, opened by name and shown; nine pictures at most, a screen first, then
  whoever spoke last.
- The worker is on each sender and each receiver before anything goes through; a track nobody named sends nothing.
- A microphone is on when the person has it on, whatever LiveKit's client writes and whenever it writes it.
- A room lost is entered again after a pause, once; one that is closed stays closed, also when an answer comes late.
- When nothing arrives any more the vault is asked, and not faster than it should be.
- On another network the client's line to the vault is closed, once for each change and only if the sound stops; a
  media server that stands still for a moment is not taken for one.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app.core.media_server import HEALTH_SECONDS

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PRELUDE = r"""
const { LiveRoom, Sender, makes, goes, quiet, lives, clock, timers } = require('./tests/js/media_room_alone.js');
const out = (o) => { console.log(JSON.stringify(o)); process.exit(0); };
const asks = (live) => live.log.filter((l) => /^(asks|leaves)/.test(l));
"""


def run(script):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    r = subprocess.run([node, "-"], input=PRELUDE + "(async () => {" + script + "})().catch((e) => { "
                       "console.error(e); process.exit(1); });", capture_output=True, text=True, encoding="utf-8",
                       cwd=ROOT, timeout=60)
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout)


def test_only_who_is_on_the_list_is_asked_for_and_shown():
    got = run("""
const { room, told, lists } = makes();
await lists('me', 'ada');
const [live] = lives;
const ada = live.comes('ada', 'microphone');
live.comes('nobody', 'microphone');
const line = live.track('ada', ada);
// Mallory's stream comes under a name that is not on the list, and Ada's under one the list does not have either.
live.track('nobody', live.comes('nobody', 'camera'));
const name = (it) => (it ? [it.stream.getTracks().length, { ...it.shows }, it.connected] : null);
const before = name(room.of('ada'));
const id = line.transform.options.stream;
await quiet();
room.opens(id, 'microphone');
const says = told.filter((m) => m.op === 'stream' && m.side === 'receive').map((m) => [m.media, m.line, m.from]);
out([live.how, live.log.slice(0, 2), asks(live), before, name(room.of('ada')), name(room.of('nobody')), says]);""")
    how, first, asked, before, after, nobody, says = got
    assert how == {"autoSubscribe": False, "maxRetries": 0} and first == ["encrypted", "connect"]
    assert asked == ["asks for ada microphone"]
    assert before == [0, {"audio": None, "video": None}, False]
    assert after == [1, {"audio": "microphone", "video": None}, True] and nobody is None
    # Each line first opens nothing, and what the media server calls it decides whose keys open it.
    assert says == [["audio", None, None], ["audio", "room 1", "ada"], ["video", None, None]]


def test_the_way_stands_once_what_goes_out_is_connected_too():
    got = run("""
const { room, page } = makes();
const ready = [];
room.enters();
ready.push(room.ready);
await quiet();
ready.push([room.state, room.ready]);                                   // nothing goes out: nothing to wait for
const sound = new MediaStreamTrack('audio');
page.audio = sound;
ready.push(room.ready);                                                 // a microphone that is not there yet
room.sends();
await quiet();
const [out1] = room.outs;
out1.sender.transport = { state: 'connecting' };
ready.push([room.stands('audio'), room.ready]);
out1.sender.transport = { state: 'connected' };
ready.push(room.ready);
room.state = 'lost';
ready.push(room.ready);
out(ready);""")
    assert got == [False, ["on", True], False, [True, False], True, False]


def test_who_leaves_is_heard_no_more_on_the_same_line():
    got = run("""
const { room, told, lists } = makes();
await lists('me', 'ada');
const [live] = lives;
const line = live.track('ada', live.comes('ada', 'microphone'));
const id = line.transform.options.stream;
room.opens(id, 'microphone');
const { stream } = room.of('ada');
await lists('me');
room.opens(id, 'microphone');
out([stream.getTracks().length, told.at(-1), room.of('ada')]);""")
    tracks, last, gone = got
    assert tracks == 0 and gone is None
    assert (last["op"], last["line"], last["from"]) == ("stream", None, None)


def test_a_line_used_again_carries_what_is_on_it_now():
    """LiveKit gives a line that ended to the next stream, and may say of the one before only afterwards that it is
    gone. Mutation: looked up by the receiver, that word takes the screen away again, or finds nothing."""
    got = run("""
const { room, told, lists } = makes();
await lists('me', 'ada', 'ben');
const [live] = lives;
const says = () => told.filter((m) => m.side === 'receive').map((m) => m.from).at(-1);
const camera = live.comes('ada', 'camera');
const line = live.track('ada', camera);
const id = line.transform.options.stream;
await quiet();
room.opens(id, 'camera');
const shows = [room.of('ada').shows.video];
const screen = live.comes('ada', 'screen_share');
live.track('ada', screen, line);
live.ends('ada', camera, { receiver: true });
shows.push(says());
room.opens(id, 'screen');
shows.push(room.of('ada').shows.video, room.of('ada').stream.getTracks().length);
live.ends('ada', screen);
shows.push(room.of('ada').shows.video, room.of('ada').stream.getTracks().length, says());
live.track('ben', live.comes('ben', 'camera'), line);
shows.push(says());
await quiet();
room.opens(id, 'camera');
out([shows, room.of('ada').shows.video, room.of('ben').shows.video, room.carried.size]);""")
    assert got == [["camera", "ada", "screen", 1, None, 0, None, "ben"], None, "camera", 1]


def test_the_camera_that_ends_late_leaves_the_screen_there():
    """Seen in Chromium: the screen has opened on a line of its own before the word comes that the camera is gone."""
    got = run("""
const { room, lists } = makes();
await lists('me', 'ada');
const [live] = lives;
const camera = live.comes('ada', 'camera');
const first = live.track('ada', camera);
await quiet();
room.opens(first.transform.options.stream, 'camera');
const second = live.track('ada', live.comes('ada', 'screen_share'));
await quiet();
room.opens(second.transform.options.stream, 'screen');
const both = room.of('ada').stream.getTracks().map((t) => t === second.track);
live.ends('ada', camera);
out([both, room.of('ada').shows.video, room.of('ada').stream.getTracks().map((t) => t === second.track)]);""")
    assert got == [[True], "screen", [True]]


def test_a_line_given_to_somebody_else_shows_nothing_of_theirs_under_the_name_before():
    """The media server gives Ada's line to Ben, and says only afterwards, or never, that Ada's has ended. A frame of
    Ada's that opened just before is not Ben's either."""
    got = run("""
const { room, lists } = makes();
await lists('me', 'ada', 'ben');
const [live] = lives;
const camera = live.comes('ada', 'camera');
const line = live.track('ada', camera);
const id = line.transform.options.stream;
await quiet();
room.opens(id, 'camera');
const shows = () => ['ada', 'ben'].map((name) => [room.of(name).stream.getTracks().length, room.of(name).shows.video]);
const before = shows();
live.track('ben', live.comes('ben', 'camera'), line);
room.opens(id, 'camera');                                       // said by the worker before it knew of Ben
const given = shows();
await quiet();
room.opens(id, 'camera');
const opened = shows();
live.ends('ada', camera, { receiver: true });
const late = shows();
// Somebody who is not in the call is given the line: it is not Ben's any more either.
live.track('mallory', live.comes('mallory', 'camera'), line);
out([before, given, opened, late, shows()]);""")
    before, given, opened, late, stranger = got
    assert before == [[1, "camera"], [0, None]] and given == [[0, None], [0, None]]
    assert opened == late == [[0, None], [1, "camera"]] and stranger == [[0, None], [0, None]]


def test_after_the_library_entered_the_room_anew_the_page_steers_what_is_sent_now():
    """LiveKit then publishes everything again by itself, and what the page had in hand is gone. Mutation: held on to,
    the camera goes on beside a screen, another microphone is never sent, and Mute is not told."""
    got = run("""
const { room, page, stops, lists } = makes();
Object.assign(page, { audio: new MediaStreamTrack('audio'), video: new MediaStreamTrack('video') });
const [camera, screen, other] = [page.video, new MediaStreamTrack('video'), new MediaStreamTrack('audio')];
await lists('me');
await goes(300);
const [live] = lives;
const sent = () => Array.from(live.localParticipant.trackPublications.values(),
    (pub) => [pub.source, pub.track.mediaStreamTrack === (pub.kind === 'audio' ? page.audio : page.video), pub.isMuted])
    .sort();
let enters;
LiveRoom.entering = new Promise((go) => { enters = go; });
const first = live.anew();
await goes(600);                                                // the page looks meanwhile, and leaves it alone
enters();
await first;
await goes(300);
const seen = [sent()];
const undone = live.log.filter((l) => l.startsWith('unpublish')).length;
Object.assign(page, { audio: other, video: screen, shows: 'screen' });
await goes(300);
seen.push(sent());
page.off.add('audio');
await goes(300);
seen.push(sent());
await live.anew();
Object.assign(page, { video: camera, shows: 'camera' });
await goes(300);
seen.push(sent());
// It entered anew while the page took the screen away: what was published again of it does not stay.
await live.localParticipant.publishTrack(screen, { source: 'screen_share' });
await goes(600);
seen.push(sent());
// The media server takes the microphone's line away: it is published again.
live.unpublished(room.sending.audio.pub.track);
const gone = sent().length;
await goes(600);
out([seen, gone, sent(), stops, live.log.filter((l) => l === 'replace').length, undone]);""")
    seen, gone, last, stops, replaced, undone = got
    speaks, silent = ["microphone", True, False], ["microphone", True, True]
    camera, screen = ["camera", True, False], ["screen_share", True, False]
    assert seen == [[camera, speaks], [speaks, screen], [silent, screen], [camera, silent], [camera, silent]]
    assert gone == 1 and last == [camera, silent] and stops == [] and (replaced, undone) == (1, 0)


def test_a_microphone_taken_off_for_a_moment_is_still_watched():
    """A phone call takes the microphone, LiveKit takes it off its line meanwhile, and the camera is turned on."""
    got = run("""
const { room, page, stops, lists } = makes();
page.audio = new MediaStreamTrack('audio');
await lists('me');
await goes(300);
const { sender } = room.sending.audio.pub.track;
sender.track = null;
page.video = new MediaStreamTrack('video');
await goes(300);
sender.track = page.audio;
const watched = Array.from(room.outs, (one) => one.media).sort();
page.audio = new MediaStreamTrack('audio');
await goes(300);
const taken = [sender.track === page.audio, stops.length];
Object.assign(page, { video: null });
await goes(300);
page.video = new MediaStreamTrack('video');
await goes(300);
const many = room.outs.size;                                    // those of lines that have ended are not kept
room.quiet();
out([watched, taken, many, sender.track]);""")
    assert got == [["audio", "video"], [True, 0], 2, None]


def test_what_is_refused_again_and_again_is_said_and_asked_for_less_often():
    got = run("""
const { room, page, lists } = makes();
page.audio = new MediaStreamTrack('audio');
LiveRoom.takesNone = true;
await lists('me');
const [live] = lives;
const tries = () => live.log.filter((l) => l.startsWith('publish')).length;
const seen = [];
for (const ms of [500, 8000, 60000]) { await goes(ms); seen.push([tries(), room.unsent]); }
LiveRoom.takesNone = false;
await goes(6000);
out([seen, room.unsent, room.stands('audio')]);""")
    (first, some, many), after, sent = got
    assert first == [1, False] and some[1] and 3 <= some[0] <= 5 and 12 <= many[0] - some[0] <= 14
    assert after is False and sent


@pytest.mark.parametrize("after", [300, 10000])
def test_a_refusal_that_takes_its_time_is_followed_by_the_same_pause(after):
    """Mutation: each look meanwhile adds a try of its own, and those follow one another without a pause."""
    got = run("""
const { room, page, lists } = makes();
page.audio = new MediaStreamTrack('audio');
LiveRoom.takesNone = true;
Object.defineProperty(LiveRoom, 'publishing', { get: () => new Promise((go) => { setTimeout(go, AFTER); }) });
await lists('me');
const [live] = lives;
await goes(120000);
const tries = live.log.filter((l) => l.startsWith('publish')).length;
const said = room.unsent;
live.says('disconnected');
await goes(3000);
out([tries, room.busy, said, lives.length, lives[1].log.some((l) => l.startsWith('publish')), room.refusals]);"""
              .replace("AFTER", str(after)))
    tries, waiting, said, rooms, again, refusals = got
    assert (20 <= tries <= 26 if after == 300 else 7 <= tries <= 10) and waiting <= 1 and said
    assert rooms == 2 and again and refusals <= 3, "the next room counts its own refusals only"


def test_a_track_that_the_library_stopped_is_told_to_the_page_once():
    """It says nothing by itself. Mutation: nothing is sent any more, and the page shows an open microphone."""
    got = run("""
const { room, page, lists } = makes();
const track = new MediaStreamTrack('audio');
page.audio = track;
await lists('me');
await goes(1000);
const before = [track.said.length, room.stands('audio')];
track.readyState = 'ended';
await goes(3000);
page.audio = new MediaStreamTrack('audio');
await goes(1000);
out([before, track.said, page.audio.said.length, room.stands('audio')]);""")
    assert got == [[0, True], ["ended"], 0, True]


def test_what_was_published_late_in_a_room_that_ended_does_not_count_in_the_next():
    got = run("""
const { room, page, told, lists } = makes();
page.audio = new MediaStreamTrack('audio');
let late;
LiveRoom.publishing = new Promise((go) => { late = go; });
await lists('me', 'ada');
const [first] = lives;
first.track('ada', first.comes('ada', 'microphone'));
await quiet();
const lines = Array.from(room.carried.keys()).concat(Array.from(room.outs, (one) => one.id));
first.says('disconnected');
await goes(3000);
LiveRoom.publishing = null;
late();
await goes(1000);
const forgot = told.filter((m) => m.op === 'forget' && m.stream).map((m) => m.stream);
out([lives.length, lines.length, forgot.sort().join() === lines.sort().join(),
     lives[1].localParticipant.trackPublications.size, room.stands('audio'), room.outs.size]);""")
    assert got == [2, 2, True, 1, True, 1]


def test_the_vault_is_asked_again_while_the_library_reconnects_and_says_whose_fault_it_is():
    got = run("""
let alive = false;
const { room, asked, lists } = makes({ silent: () => ({ alive, path: 'server' }) });
await Promise.all([lists('me'), lists('me', 'ada')]);           // two changes while the library loads
const entered = lives.length;
const [live] = lives;
const gone = () => performance.now() - room.goneAt < 1000;
live.says('reconnecting');
await goes(500);
const first = [asked.length, gone()];
await goes(20000);
const later = asked.length;
alive = true;
await goes(20000);
out([entered, first, later, asked.length, performance.now() - room.goneAt > 14000]);""")
    entered, first, later, last, over = got
    assert entered == 1 and first == [1, True] and later == 5 and last == 9 and over


def test_nine_pictures_a_screen_first_then_who_spoke_last():
    got = run("""
const { room, lists } = makes();
const names = Array.from({ length: 12 }, (_, k) => `p${k}`);
await lists('me', ...names);
const [live] = lives;
const pubs = names.map((name) => live.comes(name, 'camera'));
await goes(300);
const wanted = () => names.filter((_, k) => pubs[k].isDesired);
const first = wanted();
live.says('activeSpeakersChanged', [{ identity: 'p11' }, { identity: 'somebody else' }]);
await goes(300);
const spoke = wanted();
const screen = live.comes('p10', 'screen_share');
await goes(300);
const shown = [screen.isDesired, wanted()];
pubs[11].isMuted = true;
live.says('trackMuted', pubs[11], { identity: 'p11' });
room.chooses();
await goes(300);
out([first, spoke, shown, wanted(), room.of('p10').state]);""")
    first, spoke, (screen, with_screen), without, state = got
    names = [f"p{k}" for k in range(12)]
    assert first == names[:9]
    assert spoke == names[:8] + ["p11"]
    # The screen is one of the nine, and whoever shows one is not asked for a camera besides.
    assert screen and with_screen == names[:7] + ["p11"]
    assert without == names[:8]
    assert state == {"mic": False, "cam": True, "screen": True}


def test_what_is_asked_for_keeps_the_pace_of_the_passage():
    """The vault takes 100 messages at once and 20 a second, and LiveKit's own are among them."""
    got = run("""
const { lists } = makes();
const names = Array.from({ length: 99 }, (_, k) => `p${k}`);
await lists('me', ...names);
const [live] = lives;
names.forEach((name) => live.comes(name, 'microphone'));
names.forEach((name) => live.comes(name, 'camera'));
await quiet();
const counts = [asks(live).length];
for (let k = 0; k < 3; k += 1) { await goes(1000); counts.push(asks(live).length); }
await goes(6000);
const all = asks(live);
out([counts, all.length, new Set(all).size, all.slice(0, 99).every((l) => l.endsWith('microphone'))]);""")
    counts, all_of_them, different, sound_first = got
    assert counts[0] == 50 and all(9 <= b - a <= 13 for a, b in zip(counts, counts[1:])), counts
    assert all_of_them == different == 108 and sound_first


def test_whoever_is_muted_stays_muted():
    """Muted; into the room, another microphone, and a lost connection: at no moment is a microphone on."""
    got = run("""
const { room, page, lists } = makes();
const mic = () => Object.assign(new MediaStreamTrack('audio'), { is: false });
const wasOn = (track) => track.enabled || track.turned.includes(true);
page.off.add('audio');                                          // muted
const [first, second] = [mic(), mic()];
page.audio = first;
await lists('me');                                              // into the room
const entered = [room.state, wasOn(first), room.sending.audio.pub.isMuted];
page.audio = second;                                            // another microphone
await room.sends();
const swapped = [room.sending.audio.track === second, wasOn(second), room.sending.audio.pub.isMuted];
lives[0].says('disconnected');                                  // the connection is lost, and there again
await goes(5000);
const again = [lives.length, room.state, wasOn(first), wasOn(second), room.sending.audio.pub.isMuted];
page.off.clear();                                               // unmuted by the person
await room.sends();
out([entered, swapped, again, [wasOn(second), room.sending.audio.pub.isMuted]]);""")
    entered, swapped, again, unmuted = got
    assert entered == ["on", False, True]
    assert swapped == [True, False, True]
    assert again == [2, "on", False, False, True]
    assert unmuted == [True, False]


def test_a_microphone_is_on_when_the_person_has_it_on():
    """Mutation: without ``kept`` LiveKit's own word turns it on."""
    got = run("""
const { room, page, lists } = makes();
const [first, second] = [new MediaStreamTrack('audio'), new MediaStreamTrack('audio')];
const cam = new MediaStreamTrack('video');
Object.assign(page, { audio: first, video: cam });
page.off.add('audio').add('video');                             // muted, and the camera off, before it goes in
let gone;
LiveRoom.publishing = new Promise((done) => { gone = done; });
await lists('me');
const at_once = first.enabled;                                  // whoever left it on
[first, cam].forEach((t) => { t.turned.length = 0; });
gone();
await goes(300);
const [live] = lives;
const muted = [at_once, first.turned.concat(cam.turned).includes(true), live.log.filter((l) => l === 'mute').length];
// Muted while LiveKit still works on the track it was given.
page.off.clear();
await room.sends();
const spoken = [first.enabled, cam.enabled];
let go;
LiveRoom.publishing = new Promise((done) => { go = done; });
second.enabled = true;
page.audio = second;
const swap = room.sends();
await quiet();
page.off.add('audio');
second.enabled = false;
second.turned.length = 0;
go();
await swap;
const meanwhile = [second.enabled, second.turned.includes(true), room.sending.audio.pub.isMuted];
// Its microphone went and LiveKit muted the line by itself: the next one is heard.
page.off.clear();
second.enabled = true;
await goes(300);
await room.sending.audio.pub.mute();
await goes(300);
const heard = [second.enabled, room.sending.audio.pub.isMuted];
out([muted, spoken, meanwhile, heard, live.log.filter((l) => l === 'replace')]);""")
    muted, spoken, meanwhile, heard, replaced = got
    assert muted == [False, False, 2] and spoken == [True, True]
    assert meanwhile == [False, False, True] and heard == [True, False] and len(replaced) == 1


def test_the_worker_is_on_every_sender_and_an_unknown_track_sends_nothing():
    got = run("""
const { room, page, told, stops, lists } = makes();
page.audio = new MediaStreamTrack('audio');
page.video = new MediaStreamTrack('video');
await lists('me');
const [live] = lives;
const outs = Array.from(room.outs, ({ id, sender, put }) => [id, sender.transform === put, put.options.stream === id]);
const says = told.filter((m) => m.side === 'send').map((m) => [m.stream, m.media, m.line, m.source]);
const stranger = new Sender(new MediaStreamTrack('audio'));
live.localParticipant.says('localSenderCreated', stranger, { kind: 'audio', mediaStreamTrack: stranger.track });
await quiet();
const strange = [stranger.track, !!stranger.transform, told.filter((m) => m.side === 'send').length];
// A screen in the camera's place is a line of its own; another microphone is not, and needs the worker still there.
page.video = new MediaStreamTrack('video');
page.shows = 'screen';
await room.sends();
const screen = live.log.slice(-2);
room.sending.audio.pub.track.sender.transform = null;
page.audio = new MediaStreamTrack('audio');
await room.sends();
out([outs, says, strange, screen, stops, live.log.includes('replace')]);""")
    outs, says, strange, screen, stops, replaced = got
    assert outs == [["room 1 out 1", True, True], ["room 1 out 2", True, True]]
    assert says == [["room 1 out 1", "audio", "room 1", "microphone"], ["room 1 out 2", "video", "room 1", "camera"]]
    assert strange == [None, True, 2]
    assert screen == ["unpublish video", "publish screen_share"]
    assert stops == ["alarm"] and not replaced


def test_whoever_ends_a_line_of_pictures_its_last_ones_go_through_the_worker_first():
    """The browser throws away what it still has when a line ends, after it had counted it as sent: the numbers would
    never fit again, and an honest call would end with an alarm. LiveKit ends lines by itself as well, when a screen is
    no longer shown and when the vault allows no pictures any more."""
    got = run("""
const { room, page, seal, lists } = makes();
Object.assign(page, { audio: new MediaStreamTrack('audio'), video: new MediaStreamTrack('video') });
await lists('me');
const [live] = lives;
let empty;
seal.empties = async (link, sender, stream) => {
    live.log.push(`empties ${stream} ${link === room} ${sender === senders.video}`);
    await new Promise((go) => { empty = go; });
};
const senders = {};
const on = () => ['audio', 'video'].forEach((kind) => {
    senders[kind] = room.sending[kind].pub.track.sender;
    senders[kind].transport = { state: 'connected' };
});
on();
const seen = [];
const ends = async (how) => {
    live.log.length = 0;
    const done = how();
    await quiet();
    seen.push([...live.log]);
    empty();
    await done;
    await quiet();
    seen.push([...live.log]);
};
await ends(() => { page.video = null; return room.sends(); });
// By LiveKit itself; the page publishes again what it still wants.
page.video = new MediaStreamTrack('video');
await room.sends();
on();
await ends(() => live.localParticipant.unpublishTrack(room.sending.video.pub.track));
await room.sends();
// Sound is counted by the browser only once it came back from the worker. Of a connection that is gone nothing goes.
on();
live.log.length = 0;
await live.localParticipant.unpublishTrack(room.sending.audio.pub.track);
senders.video.transport = { state: 'closed' };
await live.localParticipant.unpublishTrack(room.sending.video.pub.track);
out([...seen, live.log]);""")
    first, ended, second, again, rest = got
    assert first == ["empties room 1 out 2 true true"] and ended == [*first, "unpublish video"]
    assert second == ["empties room 1 out 3 true true"] and again == [*second, "unpublish video"]
    assert rest == ["unpublish audio", "unpublish video"]


def test_what_the_browser_sent_is_said_line_by_line_and_without_the_worker_as_too_much():
    got = run("""
const { room, page, lists } = makes();
Object.assign(page, { audio: new MediaStreamTrack('audio'), video: new MediaStreamTrack('video') });
await lists('me');
const says = (sender, more) => { sender.getStats = async () => new Map([['o', { type: 'outbound-rtp', ...more }]]); };
const [sound, picture] = Array.from(room.outs, (out) => out.sender);
says(sound, { bytesSent: 900, retransmittedBytesSent: 90, timestamp: 1 });
says(picture, { bytesSent: 90000, framesSent: 7, timestamp: 2 });
const seen = [await room.sent()];
picture.transform = null;
seen.push((await room.sent()).map(({ n }) => String(n)));
sound.getStats = async () => { throw new Error('closed'); };
seen.push(await room.sent());
room.state = 'again';
seen.push(await room.sent());
// A line that ended while the browser was asked: what it says of it now is held against nothing.
const [first, second] = room.outs;
says(sound, { bytesSent: 9 });
const its = sound.getStats;
sound.getStats = () => { room.outs.delete(first); return its(); };
second.sender.transform = second.put;
room.state = 'on';
seen.push((await room.sent()).map(({ media }) => media));
out(seen);""")
    assert got == [[{"stream": "room 1 out 1", "media": "audio", "n": 810, "at": 1},
                    {"stream": "room 1 out 2", "media": "video", "n": 7, "at": 2}], ["810", "Infinity"], None, [],
                   ["video"]]


def test_a_room_that_is_not_marked_as_encrypted_ends_the_call():
    assert run("""
LiveRoom.encrypts = false;
const { stops, page, lists } = makes();
page.audio = new MediaStreamTrack('audio');
await lists('me');
out([stops, lives[0].log]);""") == [["alarm"], ["encrypted", "connect"]]


def test_a_worker_that_says_no_ends_the_call():
    assert run("""
const { stops, page, lists } = makes({ worker: (m) => ({ ok: m.op !== 'stream' }) });
page.audio = new MediaStreamTrack('audio');
await lists('me');
out(stops);""") == ["worker"]


def test_a_room_lost_is_entered_again_after_longer_and_longer_pauses():
    got = run("""
Math.random = () => 0.5;                                        // the pauses as they are written
const { room, lists, asked } = makes();
await lists('me', 'ada');
LiveRoom.refuses = true;
const from = clock();
const entered = [];
const was = lives[0];
was.says('disconnected');
was.says('disconnected');
const lost = [room.lost, room.state];
for (let k = 0; k < 60 && entered.length < 6; k += 1) {
    const count = lives.length;
    await goes(500);
    if (lives.length > count) entered.push(clock() - from);
}
LiveRoom.refuses = false;
await goes(5000);
const back = [room.state, room.lost, room.tries];
was.says('disconnected');                                        // a room of before has nothing to say any more
out([lost, entered, back, room.state, lives.length, asked.length > 0]);""")
    lost, entered, back, state, count, asked = got
    assert lost == [True, "again"]
    assert entered == [1000, 3000, 7000, 12000, 17000, 22000]
    assert back == ["on", False, 0] and state == "on" and count == 8 and asked


def test_a_closed_room_stays_closed():
    """The answer of the media server comes after the person has left, and so does everything else."""
    got = run("""
let go;
LiveRoom.connecting = new Promise((done) => { go = done; });
const { room, seal, stops, page, lists, told } = makes();
page.audio = new MediaStreamTrack('audio');
await lists('me', 'ada');
const closed = room.close();
go();
await goes(2000);
await closed;
room.sends();
room.said({ op: 'paused', line: room.line });
await goes(10000);
out([lives.length, lives[0].state, lives[0].log.filter((l) => /publish/.test(l)), room.state, stops, seal.links.size,
    room.secret.closed, told.map((m) => [m.op, m.line || m.stream]), timers()]);""")
    assert got == [1, "disconnected", [], "over", [], 0, True, [["forget", "room 1"]], 0]


def test_the_word_that_everybody_has_the_newest_secret_goes_to_the_worker():
    got = run("""
const { room, lists, told } = makes();
await lists('me', 'ada');
room.secret.on.held(4);
await goes(10);
out([told.filter((m) => m.op === 'held').map((m) => [m.line === room.line, m.number])]);""")
    assert got == [[[True, 4]]]


def test_nothing_is_sent_from_the_moment_it_closes():
    got = run("""
const { room, page, lists, told } = makes();
page.audio = new MediaStreamTrack('audio');
await lists('me', 'ada');
const { sender } = room.sending.audio.pub.track;
lives[0].disconnect = () => new Promise(() => {});              // LiveKit hangs
const closed = room.close();
const at_once = sender.track;
await goes(1100);
await closed;
out([at_once, told.filter((m) => m.op === 'forget').map((m) => m.line || m.stream)]);""")
    assert got == [None, ["room 1", "room 1 out 1"]]


def test_the_vault_is_asked_when_nothing_arrives():
    got = run("""
let answer = { alive: true, path: 'server' };
const { room, asked, stops, lists } = makes({ silent: () => answer });
await lists('me', 'ada');
const [live] = lives;
const pub = live.comes('ada', 'microphone');
const line = live.track('ada', pub);
for (let k = 0; k < 20; k += 1) { line.bytes += 100; await goes(250); }
const flows = [asked.length, room.lost, room.deafening];
const from = clock();
await goes(12000);
const silent = [asked.map((at) => at - from), room.lost, room.deafening];
answer = { alive: false, path: 'mesh' };                        // the vault has decided: between the browsers
await goes(5000);
const over = [room.lost, stops];
pub.isMuted = true;                                             // nobody's sound is on: nothing has to arrive
live.says('trackMuted', pub, { identity: 'ada' });
await goes(1000);
const count = asked.length;
await goes(20000);
out([flows, silent, over, asked.length - count, room.lost]);""")
    flows, (asked, lost, deafening), over, more, still = got
    assert flows == [0, False, False]
    # After a second and a half (and the look it takes), then every five seconds.
    assert len(asked) == 3 and 1500 <= asked[0] <= 2000, asked
    assert all(5000 <= b - a <= 5500 for a, b in zip(asked, asked[1:])), asked
    assert not lost and deafening
    assert over[1] == ["read"] and more == 0 and not still


def test_a_vault_that_does_not_answer_leaves_the_room_lost():
    assert run("""
const { room, lists } = makes({ silent: () => Promise.reject(new Error('away')) });
await lists('me', 'ada');
const line = lives[0].track('ada', lives[0].comes('ada', 'microphone'));
line.bytes = 100;
await goes(3500);
const soon = room.lost;
await goes(1500);
const late = room.lost;
const dead = [];                                                // as Chromium counts a way that leads nowhere
for (const bytes of [0, 100, 40, 100]) { line.bytes = bytes; await goes(500); dead.push(room.lost); }
line.bytes = 101;
await goes(500);
out([soon, late, dead, room.lost, room.deafening]);""") == [False, True, [True] * 4, False, False]


def test_what_the_worker_says_counts_for_its_own_line_only():
    assert run("""
const { room, lists } = makes();
await lists('me', 'ada');
const says = (op, line) => { room.said({ op, line }); return room.paused; };
out([says('paused', 'room 7'), says('paused', room.line), says('resumed', 'room 7'), says('resumed', room.line)]);
""") == [False, True, True, False]


def test_nothing_turns_the_encryption_off():
    assert run("""
const { room, lists } = makes();
await lists('me');
const slot = lives[0].options.encryption.e2eeManager;
slot.setParticipantCryptorEnabled(false, 'me');
slot.setLocalParticipantCryptorEnabled(false);
const said = await slot.encryptData(new Uint8Array(1)).then(() => 'went', () => 'no');
out([slot.isEnabled, slot.isDataChannelEncryptionEnabled, said]);""") == [True, False, "no"]


# Two people, both microphones on, ada's sound coming every 20 ms while ``flows``: the lines closed, by when.
TALKS = r"""
const talks = async (more) => {
    const it = makes({ silent: () => ({ alive: true, path: 'server' }), ...more });
    it.page.audio = new MediaStreamTrack('audio');
    await it.lists('me', 'ada');
    const [live] = lives;
    it.ada = live.comes('ada', 'microphone');
    const line = live.track('ada', it.ada);
    const mine = Array.from(it.room.outs)[0].sender;
    it.from = clock();
    Object.assign(it, { live, line, mine, flows: true, answers: true, closed: [] });
    mine.back = 0;
    setInterval(() => { if (it.flows) { line.packets += 1; line.bytes += 100; } }, 20);
    setInterval(() => { if (it.answers) mine.back += 60; }, 500);
    const { close } = WebSocket.prototype;
    WebSocket.prototype.close = function closes() { it.closed.push(clock() - it.from); close.call(this); };
    await goes(2000);
    it.from = clock();
    // This device is on another network: the sound stops, both ways.
    it.goes = () => { it.flows = false; it.answers = false; };
    it.comes = () => { it.flows = true; it.answers = true; };
    it.over = () => live.log.filter((l) => /^line/.test(l));
    return it;
};
"""


def test_on_another_network_the_line_to_the_vault_is_closed_as_soon_as_the_sound_stops_and_once():
    got = run(TALKS + """
const it = await talks();
const other = new WebSocket('wss://vault/ws');                  // the page's own
it.goes();
it.room.moved();
await goes(100);
it.room.moved();                                                // the browser says it twice
await goes(1000);
const [first, second] = it.live.lines;
first.ends();                                                   // now the browser gives the dead one up
await goes(1000);
it.comes();
await goes(5000);
out([it.closed, it.over(), it.live.lines.length, first.closed, second.closed, other.closed, it.room.state,
    lives.length, it.live.log.filter((l) => /^(connect|publish|disconnect)/.test(l))]);""")
    closed, over, lines, first, second, other, state, rooms, log = got
    assert len(closed) == 1 and 200 <= closed[0] <= 500, closed
    assert over == ["line over: another network"], "the client heard of it more than once"
    assert (lines, first, second, other) == (2, 1, 0, 0)
    # The same place in the room and the same senders.
    assert (state, rooms, log) == ("on", 1, ["connect", "publish microphone"])


def test_a_change_of_network_without_effect_leaves_the_line_alone():
    assert run(TALKS + """
const it = await talks();
it.room.moved();                                                // a second network, beside the one in use
await goes(5000);
const beside = it.closed.length;
it.from = clock();
it.room.moved();
await goes(1500);
it.goes();                                                      // the one in use goes a moment after the word
await goes(600);
out([beside, it.closed.length, it.closed[0] >= 1700 && it.closed[0] <= 2100]);""") == [0, 1, True]


def test_several_changes_of_network_in_a_row_close_the_newest_line_and_ten_a_minute_at_most():
    got = run(TALKS + """
const it = await talks();
it.goes();
it.room.moved();
await goes(500);
it.room.moved();                                                // the new line is on a network that went too
await goes(3000);
const two = [...it.closed];
for (let k = 0; k < 20; k += 1) { it.room.moved(); await goes(1500); }
const many = it.closed.length;
await goes(60000);
it.room.moved();
await goes(2000);
out([two, it.live.lines.slice(0, 4).map((l) => l.closed), many, it.closed.length]);""")
    (first, second), closed, many, later = got
    assert second - first >= 1000, "the client had no time to come back"
    assert closed == [1, 1, 1, 1] and many == 10 and later == 11


def test_a_word_of_another_network_holds_for_three_seconds_and_another_word_begins_them_anew():
    assert run(TALKS + """
const it = await talks();
it.room.moved();
await goes(2500);
it.room.moved();
await goes(2000);
it.goes();
await goes(600);
const anew = it.closed.length;
it.comes();
await goes(5000);
it.room.moved();
await goes(3500);
it.goes();                                                      // a silence of its own: that takes longer
await goes(1000);
const old = it.closed.length;
await goes(1500);
out([anew, old, it.closed.length]);""") == [1, 1, 2]


def test_a_line_that_is_over_already_is_not_closed_once_more():
    """The client waits a moment before it opens the next one."""
    assert run(TALKS + """
const it = await talks();
it.live.opens = () => {};
it.goes();
it.live.lines[0].ends();
it.room.moved();
await goes(3000);
out([it.closed.length, it.room.cuts.length, it.over()]);""") == [0, 0, ["line over: given up"]]


def test_the_next_call_of_the_page_has_a_line_of_its_own_and_the_browsers_way_to_open_one_is_changed_once():
    assert run(TALKS + """
const it = await talks();
const opens = WebSocket;
await it.room.close();
const { room, page, lists } = makes({ url: 'wss://vault/next/media', silent: () => ({ alive: true }) });
page.audio = new MediaStreamTrack('audio');
await lists('me', 'ada');
const live = lives[1];
live.track('ada', live.comes('ada', 'microphone'));
await goes(100);
room.moved();
await goes(1000);
out([it.live.lines.map((l) => l.closed), live.lines.map((l) => l.closed), WebSocket === opens]);"""
               ) == [[0], [1, 0], True]


def test_a_network_that_comes_and_goes_does_not_use_up_the_passages_of_a_room_that_is_not_entered():
    """The vault opens twenty passages a minute for one session. The next one waits for the first to be a minute old."""
    often, pause = run("""
Math.random = () => 0.5;
const { room, lists } = makes();
LiveRoom.refuses = true;
lists('me', 'ada');
await goes(30000);
let from = lives.length;
for (let k = 0; k < 40; k += 1) { room.moved(); await goes(1500); }
const often = lives.length - from;
await goes(61000);
from = lives.length;
room.moved();
await goes(3000);                                               // the pauses begin anew too
out([often, lives.length - from]);""")
    assert often <= 20 and pause == 3, (often, pause)


def test_a_change_of_network_while_the_room_is_entered_closes_nothing_and_ends_a_pause():
    got = run("""
const { room, lists } = makes();
LiveRoom.connecting = new Promise(() => {});
lists('me', 'ada');
await goes(500);
const before = [lives.length, room.state];
room.moved();
await goes(3000);
const entering = [lives.length, room.state];
room.quiet();
const [other] = [makes()];
LiveRoom.connecting = null;
LiveRoom.refuses = true;
for (let k = 0; k < 5; k += 1) { if (k === 0) other.lists('me', 'ada'); await goes(8000); }
const waits = !!other.room.again;
const tries = lives.length;
LiveRoom.refuses = false;
other.room.moved();
await goes(100);
out([before, entering, waits, lives.length - tries, other.room.state]);""")
    before, entering, waits, more, state = got
    assert before == entering, "the room was entered once more beside the first try"
    assert waits and (more, state) == (1, "on")


@pytest.mark.parametrize("off", [False, True], ids=["microphone on", "microphone off"])
@pytest.mark.parametrize("who, closes", [("this device", 1), ("the other person", 0)])
def test_silence_that_nobody_told_of_closes_the_line_when_it_is_this_devices_own(who, closes, off):
    """The browser says nothing of another network. While the media server answers to this page's own sound, it is the
    only other person who is gone."""
    got = run(TALKS + f"""
const it = await talks();
if ({'true' if off else 'false'}) it.page.off.add('audio');
it.flows = false;
it.answers = {'true' if who == 'the other person' else 'false'};
await goes(13000);
out([it.closed, it.asked.length, it.over().length]);""")
    closed, asked, over = got
    assert asked == 3 and len(closed) == over == closes, got         # once, however long it stays silent
    assert not closed or 1700 <= closed[0] <= 2250, closed


# The vault's own answer (nothing_heard in app/api/media_passage_router.py): it asks the media server, for a second at
# most, or stands still itself.
STANDS = """
const still = async (ms, { vault = false } = {}) => {
    const wait = (much) => new Promise((go) => { setTimeout(go, Math.max(0, much)); });
    const end = () => it.from + ms - clock();
    const it = await talks({ silent: async () => {
        if (vault) { await wait(end()); return { alive: true, path: 'server' }; }
        const late = end() > 1000;
        await wait(Math.min(1000, end()));
        return { alive: !late, path: 'server' };
    } });
    it.goes();
    await goes(ms);
    setTimeout(it.comes, 40);                                   // the word is there before the first sound
    return it;
};
"""


@pytest.mark.parametrize("what", ["the media server", "the whole server"])
@pytest.mark.parametrize("ms", [1000, 1510, 1730, 1980, 2000, 2230, 2480])      # the page looks every 250 ms
def test_a_server_that_stands_still_for_a_moment_is_not_taken_for_another_network(what, ms):
    """It goes on by itself. A new line in the middle of it cost a Chromium's own sound another two and a half
    seconds."""
    closed, silence = run(TALKS + STANDS + f"""
const it = await still({ms}, {{ vault: {'true' if what == 'the whole server' else 'false'} }});
await goes(4000);
out([it.closed, it.room.silence]);""")
    assert closed == [] and silence < 500, (closed, silence)


def test_a_call_too_large_for_the_browsers_waits_for_a_media_server_that_stands_still_for_long():
    """The vault says each time that it does not answer: a new line would not help."""
    closed, asked = run(TALKS + STANDS + """
const it = await still(8000);
await goes(6000);
out([it.closed, it.asked.length]);""")
    assert closed == [] and asked == 2, (closed, asked)


def test_without_a_word_of_the_vault_the_line_is_closed_a_moment_later():
    """Another network that took the way to the vault too: its answer never comes. The page waits longer than the vault
    does for the media server, or it would not know the one from the other."""
    closed, waits = run(TALKS + """
const it = await talks({ silent: () => new Promise(() => {}) });
it.goes();
await goes(4500);
out([it.closed, it.asked[0] - it.from]);""")
    assert len(closed) == 1 and 1500 <= waits <= 2000, (closed, waits)
    assert HEALTH_SECONDS * 1000 + 200 <= closed[0] - waits <= HEALTH_SECONDS * 1000 + 500, (closed, waits)


@pytest.mark.parametrize("word", ["none", "alive"])
def test_a_firefox_does_not_wait_for_the_word_of_the_vault(word):
    """On another network its question goes out over the connection that is gone, so it would wait in vain; and a line
    closed while the media server stands still costs it no sound."""
    closed = run("""
Object.defineProperty(globalThis, 'navigator', { configurable: true, value: {
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0' } });
""" + TALKS + f"""
const it = await talks({'{ silent: () => new Promise(() => {}) }' if word == 'none' else ''});
it.goes();
await goes(4500);
out(it.closed);""")
    assert len(closed) == 1 and 1500 <= closed[0] <= 2000, closed


@pytest.mark.parametrize("name", [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36 "
    "Edg/151.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 "
    "Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/153.0 "
    "Mobile/15E148 Safari/605.1.15",
], ids=["Chrome", "Edge", "Safari", "Firefox on an iPhone"])
def test_every_other_browser_waits_for_the_word_of_the_vault(name):
    """By the names that they really give themselves. All of them say that they are like Gecko, and the Firefox of an
    iPhone is a Safari inside."""
    closed = run(f"""
Object.defineProperty(globalThis, 'navigator', {{ configurable: true, value: {{ userAgent: {json.dumps(name)} }} }});
""" + TALKS + STANDS + """
const it = await still(2000);
await goes(4000);
out(it.closed);""")
    assert closed == [], closed


def test_the_word_of_the_vault_counts_for_one_silence():
    """The vault is asked every five seconds in one silence, and anew in the next one: another network, which it found
    out, then a server that stands still, then another network again."""
    closed, asked = run(TALKS + """
let till = 0;
const it = await talks({ silent: async () => {
    await new Promise((go) => { setTimeout(go, Math.max(0, till - clock())); });
    return { alive: true, path: 'server' };
} });
const closed = [];
for (const still of [0, 2000, 0]) {
    it.from = clock();
    it.closed.length = 0;
    till = clock() + still;
    it.goes();
    await goes(still || 2300);
    closed.push([...it.closed]);
    it.live.says('reconnected');
    it.comes();
    await goes(600);
}
out([closed, it.asked.length]);""")
    (first,), still, (third,) = closed
    assert still == [] and asked == 3, (closed, asked)
    assert 1700 <= first <= 2250 and 1700 <= third <= 2250, closed


def test_while_the_answers_come_the_vault_is_asked_every_five_seconds_at_most():
    """The only other person comes and goes, over and over: that is not a new silence of this device's own each time."""
    closed, waits = run(TALKS + """
const it = await talks();
for (let k = 0; k < 6; k += 1) {
    it.flows = false;
    await goes(2000);
    it.flows = true;
    await goes(300);
}
out([it.closed, it.asked.map((at) => at - it.from)]);""")
    assert closed == [] and len(waits) == 3 and all(b - a >= 5000 for a, b in zip(waits, waits[1:])), (closed, waits)


@pytest.mark.parametrize("off", [False, True], ids=["speaks", "is muted too"])
def test_one_whom_nobody_with_a_microphone_on_is_with_comes_back_half_a_second_later(off):
    """Nobody else's sound comes that could stop, but the media server's answers do, about twice a second."""
    calm, closed, asked = run(TALKS + f"""
const it = await talks();
it.line.bytes = 1e9;                                            // each connection is counted by itself
await goes(500);
it.ada.isMuted = true;
it.live.says('trackMuted', it.ada, {{ identity: 'ada' }});
if ({'true' if off else 'false'}) it.page.off.add('audio');
it.flows = false;
await goes(20000);
const calm = [it.closed.length, it.asked.length];
it.from = clock();
it.answers = false;
await goes(4000);
out([calm, it.closed, it.asked.length]);""")
    assert calm == [0, 0], "somebody's silence was taken for another network"
    assert len(closed) == 1 and 1750 <= closed[0] <= 2750 and asked == 1, (closed, asked)


@pytest.mark.parametrize("phase", [0, 130, 260, 390])            # when the answers come, against the stand still
def test_one_who_speaks_alone_does_not_ask_the_vault_too_early(phase):
    """The vault asks the media server for one second, and a call of up to six goes on between the browsers for good
    when that says nothing. One who hears nobody knows of the silence only by the answers, the last of which came up to
    0.7 s before it: asked 1.5 s after that, the vault took a media server that stood still for two seconds for one that
    is gone."""
    closed, words, asked = run(TALKS + f"""
const words = [];
let till = Infinity;
const it = await talks({{ silent: async () => {{
    const rest = Math.max(0, till - clock());
    await new Promise((go) => {{ setTimeout(go, Math.min(1000, rest)); }});
    words.push(rest <= 1000);
    return {{ alive: rest <= 1000, path: 'server' }};
}} }});
it.ada.isMuted = true;
it.live.says('trackMuted', it.ada, {{ identity: 'ada' }});
it.flows = false;
await goes(3000 + {phase});
it.answers = false;                                             // one of them is late
await goes(500);
till = clock() + 2000;
await goes(2000);
it.mine.back += 60;                                             // what waited meanwhile comes at once
it.answers = true;
await goes(4000);
out([it.closed, words, it.asked.map((at) => at - till + 2000)]);""")
    assert closed == [] and words == [True] and asked[0] >= 1000, (closed, words, asked)


def test_a_way_over_which_nothing_has_come_yet_is_not_taken_for_one_that_went():
    """On a slow network the way for this page's sound takes seconds to come up."""
    assert run("""
const it = makes({ silent: () => ({ alive: true, path: 'server' }) });
it.page.audio = new MediaStreamTrack('audio');
await it.lists('me', 'ada');
const [live] = lives;
const [{ sender }] = Array.from(it.room.outs);
sender.back = 0;
await goes(12000);
const entering = [live.lines.length, it.asked.length, it.room.lost];
const ada = live.comes('ada', 'microphone');                    // nor is it when somebody else falls silent meanwhile
live.track('ada', ada);
await goes(3000);
entering.push(live.lines.length, it.asked.length);
ada.isMuted = true;
live.says('trackMuted', ada, { identity: 'ada' });
sender.back = 100;
await goes(1000);
const stands = live.lines.length;
await goes(3000);                                               // and now it does go
out([it.room.state, entering, stands, live.lines.length]);""") == ["on", [1, 0, False, 1, 1], 1, 2]


def test_in_a_room_that_is_entered_again_the_silence_before_does_not_count():
    entered, silence, lost = run(TALKS + """
const it = await talks();
it.goes();
await goes(1000);
LiveRoom.refuses = true;
it.live.says('disconnected');
await goes(12000);
LiveRoom.refuses = false;
while (it.room.state !== 'on') await goes(10);
out([lives.length > 1, it.room.silence, it.room.lost]);""")
    assert entered and silence < 250 and lost is False, (entered, silence, lost)


def test_a_microphone_that_is_gone_is_not_waited_for():
    """No sound is sent any more, and pictures stop with the camera. So nothing is answered: no sign that the network
    went."""
    assert run(TALKS + """
const it = await talks();
it.page.video = new MediaStreamTrack('video');
await goes(1000);
Array.from(it.room.outs).find((out) => out.media === 'video').sender.back = 5;
it.ada.isMuted = true;
it.live.says('trackMuted', it.ada, { identity: 'ada' });
it.page.audio = null;
it.goes();
await goes(15000);
out([it.closed.length, it.asked.length, it.room.lost]);""") == [0, 0, False]


def test_a_sender_that_is_closed_while_it_is_asked_is_no_error_of_the_page():
    assert run(TALKS + """
const errors = [];
process.on('unhandledRejection', (e) => errors.push(e.message));
const it = await talks();
it.goes();
it.mine.getStats = async () => { throw new Error('closed'); };
await goes(5000);
out(errors);""") == []


def test_a_silence_that_goes_on_over_the_new_line_is_said_and_closes_it_only_now_and_then():
    """On a network from which the vault is reached and the media server is not, the client is back each time."""
    closed, said, state, after = run(TALKS + """
const it = await talks();
it.live.opens = function opens() {
    LiveRoom.prototype.opens.call(this);
    setTimeout(() => this.says('reconnected'), 500);
};
it.goes();
const said = [], closed = [];
for (let s = 0; s < 40; s += 1) { await goes(1000); said.push(it.room.deafening); closed.push(it.closed.length); }
const { state } = it.room;
it.comes();
await goes(1000);
out([closed, said, state, it.room.silence]);""")
    assert closed[5] == 1 and 5 <= closed[-1] <= 8 and max(b - a for a, b in zip(closed, closed[1:])) == 1, closed
    assert state == "on" and after < 500, (state, after)
    assert said == [False] * 10 + [True] * 30 or said == [False] * 9 + [True] * 31, said


def test_in_a_silence_a_line_that_the_client_opened_by_itself_is_left_alone():
    got = run(TALKS + """
const it = await talks();
it.goes();
await goes(1000);
it.live.lines[0].ends();                                        // and the client opens another
await goes(12000);
out([it.closed.length, it.asked.length, it.over()]);""")
    assert got == [0, 3, ["line over: given up"]]


def test_a_way_that_is_given_up_takes_its_count_with_it_and_the_next_one_counts_at_once():
    """After another network the sound comes over another way, whose count begins at nothing."""
    assert run("""
const { room, asked, lists } = makes({ silent: () => ({ alive: true, path: 'server' }) });
await lists('me', 'ada');
const line = lives[0].track('ada', lives[0].comes('ada', 'microphone'));
line.ways = { old: 0 };
for (let k = 0; k < 20; k += 1) { line.ways.old += 1000; await goes(250); }
line.ways = { new: 0 };
for (let k = 0; k < 20; k += 1) { line.ways.new += 100; await goes(250); }
out([asked.length, room.lost]);""") == [0, False]
