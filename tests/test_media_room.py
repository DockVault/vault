"""One page's room at the media server (static/js/media_room.js), run in Node with everything around it pretended
(tests/js/media_room_alone.js).

- Only who is on the vault's list is asked for, opened by name and shown; nine pictures at most, a screen first, then
  whoever spoke last.
- The worker is on each sender and each receiver before anything goes through; a track nobody named sends nothing.
- A microphone is on when the person has it on, whatever LiveKit's client writes and whenever it writes it.
- A room lost is entered again after a pause, once; one that is closed stays closed, also when an answer comes late.
- When nothing arrives any more the vault is asked, and not faster than it should be.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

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
room.opens(first.transform.options.stream, 'camera');
const second = live.track('ada', live.comes('ada', 'screen_share'));
room.opens(second.transform.options.stream, 'screen');
const both = room.of('ada').stream.getTracks().map((t) => t === second.track);
live.ends('ada', camera);
out([both, room.of('ada').shows.video, room.of('ada').stream.getTracks().map((t) => t === second.track)]);""")
    assert got == [[True], "screen", [True]]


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
