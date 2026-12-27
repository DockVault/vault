"""The page of a group call (static/js/group_calls.js) in Node.

- Encrypted: every connection has the certificate its keys are bound to and sends nothing without the worker; no track
  gets on a sender but through the encrypted side; everybody on the list has a tile, under the name on it.
- Without the cryptography there is no call: no place is taken, no microphone opened, and it says why.
- A vault or a browser that cannot do the one this page is for: no call, and it says why.
- What ends the call on this device takes the devices back, leaves, and stays on the screen.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PRELUDE = r"""
const { Vault, fast, rest, page } = require('./tests/js/group_call_page.js');
const vault = new Vault();
const join = async (...who) => {
    const tabs = [];
    for (const w of who) { tabs.push(await vault.tab(w)); await vault.quiet(); }
    return tabs;
};
const out = (o) => { console.log(JSON.stringify(o)); process.exit(0); };
const until = async (fits, ms = 8000) => {
    for (let left = ms; left > 0 && !fits(); left -= 5) await rest(5);
    return !!fits();
};
const id = (name) => document.getElementById(name);
const asked = (tab, what) => tab.asked.filter(([path]) => path === what).length;
"""


def run(script):
    node = shutil.which("node")
    if not node:
        if os.environ.get("CI"):
            pytest.fail("Node.js is needed for this test in CI")
        pytest.skip("Node.js is not installed")
    r = subprocess.run([node, "-"], input=PRELUDE + "(async () => {" + script + "})().catch((e) => { "
                       "console.error(e); process.exit(1); });", capture_output=True, text=True, encoding="utf-8",
                       cwd=ROOT, timeout=90)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


# ---- an encrypted call

def test_who_joins_is_connected_to_everybody_through_the_encrypted_side_only():
    got = run("""
await join('ben', 'tom');
const ada = await page(vault, 'ada');
await ada.joins('video');
const done = await until(() => vault.complete && ada.tile('ben') && ada.tile('tom'));
const sent = ada.asked.find(([path]) => path === 'join')[1];
out([done, sent.media, sent.key === ada.mesh.tab.publicKey, ada.direct, ada.toasts,
     ada.made.map((pc) => [pc.config.encodedInsertableStreams, pc.config.certificates.length, pc.lines.length]),
     ['ben', 'tom'].map((who) => ada.to(who).link.wants),
     ['ben', 'tom', 'ada'].map((who) => ada.tile(who).querySelectorAll('.group-call-check').length),
     ada.call.stage.textContent.includes('Browser to browser')]);""")
    wants = {"audio": "microphone 1 as microphone", "video": "camera as camera"}
    assert got == [True, {"v": 1}, True, [], [], [[True, 1, 2]] * 2, [wants, wants], [1, 1, 1], False]


@pytest.mark.parametrize("what", ["late", "offer lost", "answer lost"])
def test_a_first_offer_answered_late_or_lost_once_makes_one_connection(what):
    """Late: every answer takes longer than the page waits before it offers again."""
    got = run(f"""
fast(20);
const what = '{what}';
const [ben] = await join('ben');
const seen = {{ offer: 0, answer: 0 }};
const offers = [];
vault.change = (tab, ev) => {{
    const type = ev.signal && ev.signal.type;
    if (ev.let || !(type in seen)) return ev;
    seen[type] += 1;
    if (type === 'offer') offers.push([ev.signal.try || 0, ev.signal.half]);
    if (what === `${{type}} lost` && seen[type] === 1) return null;
    if (what !== 'late' || type !== 'answer') return ev;
    setTimeout(() => vault.gives(tab, {{ ...ev, let: true }}), 26000);
    return null;
}};
const ada = await page(vault, 'ada');
await ada.joins();
const done = await until(() => vault.complete);
const {{ secret }} = ada.to('ben').link;
await rest(3000);                                   // a minute
out([done, vault.complete, ada.to('ben').link.secret === secret, ada.made.length, ben.made, offers.length,
     new Set(offers.map(String)).size, ada.toasts]);""")
    assert got == [True, True, True, 1, 1, 2, 1, []], got


def test_who_began_the_call_answers_and_shows_everybody_on_the_list():
    got = run("""
const ada = await page(vault, 'ada');
await ada.joins();
const alone = [id('group-call-sign') !== null, ada.call.grid.dataset.count];
const [ben] = await join('ben');
const done = await until(() => vault.complete && ada.tile('ben'));      // once ben is heard, or after a moment
const label = (who) => ada.tile(who).getAttribute('aria-label');
const both = [ada.call.grid.dataset.count, label('ben'), ada.direct];
const link = ada.to('ben').link;
vault.leaves(ben, { stays: true });
await vault.quiet();
out([alone, done, both, [ada.tile('ben'), ada.to('ben'), link.over, link.secret, ada.call.grid.dataset.count]]);""")
    assert got == [[True, "1"], True, ["2", "ben", []], [None, None, True, None, "1"]]


def test_who_is_on_the_list_without_a_connection_has_a_tile_too():
    got = run("""
await join('ben');
vault.change = (tab, ev) => {
    if (ev.whole) Object.keys(ev.whole.keys).forEach((name) => {
        if (ev.whole.people.find((p) => p[2] === name)[1] === 'ben') delete ev.whole.keys[name];
    });
    return ev;
};
const ada = await page(vault, 'ada');
await ada.joins();
await vault.quiet();
const note = ada.tile('ben').querySelector('.group-call-unreachable');
out([ada.to('ben'), ada.call.grid.dataset.count, ada.tile('ben').dataset.wrong, note.hidden,
     note.firstChild.textContent, ada.tile('ben').querySelector('.group-call-weak').hidden, !!id('group-call-waiting')]);""")
    # Nothing is waited for: the call is there at once, and says it.
    assert got == [None, "2", "no-keys", False,
                   "ben's page sent no keys. Ask them to reload it, then try again.", True, False]


def test_what_is_told_while_the_join_is_on_its_way_is_not_lost():
    got = run("""
const ada = await page(vault, 'ada');
ada.before = async () => { ada.before = null; await vault.tab('ben'); await rest(60); };
await ada.joins();
out([await until(() => vault.complete && ada.tile('ben')), ada.call.grid.dataset.count]);""")
    assert got == [True, "2"]


def test_a_setup_message_that_names_no_call_makes_no_connection_while_the_page_prepares():
    """Until its join is answered the page has no call, and a message of no call would fit it."""
    got = run("""
const ben = await vault.tab('ben');
const ada = await page(vault, 'ada');
let asked = 0;
const Real = window.RTCPeerConnection;
window.RTCPeerConnection = global.RTCPeerConnection = new Proxy(Real, { construct(target, args) {
    asked += 1;
    if (!(args[0].certificates || [])[0]) throw new TypeError('no certificate');     // as every browser does
    return Reflect.construct(target, args);
} });
const says = () => ['offer', 'answer'].forEach((type) => window.dispatchEvent({ type: 'dockvault:group-call', detail: {
    call_event: 'signal', call_id: null, conversation_id: null, actor_id: 'ben', device: 'd'.repeat(22),
    to_device: window.GroupCalls._device, signal: { type, sdp: 'v=0', gen: 1 } } }));
let early = null;
const { Mesh } = window.GroupCallCrypto;
const open = Mesh.open;
Mesh.open = async (...given) => { says(); await rest(40); early = asked; return open.apply(Mesh, given); };
await ada.joins();
out([early, await until(() => vault.complete && ada.tile('ben')), asked]);""")
    assert got == [0, True, 1]


def test_who_leaves_while_the_join_is_on_its_way_is_not_shown():
    got = run("""
const [ben, tom] = await join('ben', 'tom');
const ada = await page(vault, 'ada');
ada.before = async () => { ada.before = null; vault.leaves(tom); await rest(60); };
await ada.joins();
const done = await until(() => vault.complete && ada.call.grid.dataset.count === '2', 15000);
const reads = vault.log.filter(([what, who]) => what === 'read' && who === 'ada').length;
out([done, ada.tile('tom') === null, reads]);""")
    # The change itself was kept: the list did not have to be read again.
    assert got == [True, True, 0]


def test_candidates_go_after_the_message_that_has_the_number_of_their_connection():
    got = run("""
await join('ben');
const ada = await page(vault, 'ada');
ada.slow(400);                                  // longer than candidates are gathered before they go
await ada.joins();
await until(() => vault.complete);
await rest(300);
out(ada.asked.filter(([path]) => path === 'signal').map(([, body]) => body.data.type));""")
    assert got == ["offer", "candidates"]


def test_a_connection_whose_own_encryption_ended_is_made_anew_and_not_offered_again():
    got = run("""
await join('ben');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete);
const offers = () => ada.asked.filter(([path, body]) => path === 'signal' && body.data.type === 'offer')
    .map(([, body]) => [body.data.try || 0, body.data.gen]);
const { pc } = ada.to('ben');
pc.goes('failed');                              // the way is gone: new addresses for the same connection
await until(() => offers().length === 2);
await vault.quiet();
pc.goes('connected');
pc.goes('failed', 'failed');
await until(() => ada.made.length === 2 && vault.complete);
await vault.quiet();
out([offers(), ada.made.length, pc.signalingState, vault.complete, id('group-call-sign').dataset.state]);""")
    assert got == [[[0, 1], [1, 1], [0, 2]], 2, "closed", True, "encrypted"]


LOST = """
fast(10);
const started = Date.now();
Date.now = () => started + performance.now();
let sockets = 0;
globalThis.renewAppSocket = () => { sockets += 1; };
const words = (who, type) => ada.asked.filter(([path, body]) => path === 'signal' && body.data.type === type
    && body.to_user === vault.idOf(who));
let away = null;                                // whose words do not arrive, on the way to ada or from her
vault.change = (tab, ev) => (away && ev.call_event === 'signal' && [tab.id, ev.actor_id].includes(vault.idOf(away))
    ? null : ev);
"""


@pytest.mark.parametrize("offers", [True, False], ids=["offers", "asks"])
def test_somebody_nothing_comes_from_is_asked_again_until_an_answer_comes(offers):
    """The same connection with the same keys, however often: an offer is said three times, each new one has a number of
    its own. The app's socket is opened anew once, also while somebody else is heard: it may only look open."""
    come = ["await join('ben', 'tom');", "const ada = await page(vault, 'ada');", "await ada.joins();"]
    got = run(LOST + "\n".join(come if offers else [*come[1:], come[0]]) + f"""
await until(() => vault.complete);
await rest(300);                                // read a few times
const peer = ada.to('ben');
const {{ secret }} = peer.link;
const type = '{'offer' if offers else 'restart'}';
const before = words('ben', type).length;
[peer.pc.mute, away] = [true, 'ben'];
await rest(1300);
const asked = words('ben', type).slice(before);
[peer.pc.mute, away] = [false, null];
await until(() => peer.pc.signalingState === 'stable' && !peer.asked);
await rest(500);
const after = words('ben', type).length;
await rest(800);
out([asked.length >= 3, new Set(asked.map(([, body]) => body.data.half || '')).size,
     asked.map(([, body]) => body.data.try || 0), words('ben', type).length - after, words('tom', type).length,
     ada.to('ben') === peer, peer.link.secret === secret, vault.complete, sockets]);""")
    tries = got.pop(2)
    assert tries == ([1 + n // 3 for n in range(len(tries))] if offers else [0] * len(tries))
    assert got == [True, 1, 0, 1 if offers else 0, True, True, True, 1]


def test_with_nobody_else_in_the_call_the_socket_is_opened_anew_once_and_asked_through_again():
    got = run(LOST + """await join('ben');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete);
await rest(300);
const { pc } = ada.to('ben');
[pc.mute, away] = [true, 'ben'];
await until(() => sockets > 0);
await rest(900);                                // asked again meanwhile, and not opened anew each time
const before = words('ben', 'offer').length;
away = null;
window.dispatchEvent({ type: 'dockvault:socket', detail: { state: 'open' } });
await until(() => words('ben', 'offer').length > before && pc.signalingState === 'stable');
pc.mute = false;
await rest(1000);
out([before > 3, words('ben', 'offer').length - before, sockets, vault.complete]);""")
    assert got == [True, 1, 1, True]


def test_an_offer_of_a_new_connection_that_is_lost_is_made_again_within_seconds():
    """The one before was up, and its own encryption ended with a network: so may the new offer be lost with it. Said
    again twice as it is, then one with new addresses and a number of its own; three seconds lie between any two."""
    got = run(LOST + """await join('ben', 'tom');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete);
await rest(300);
const made = ada.made.length;
const old = ada.to('ben').pc;
away = 'ben';
old.connectionState = 'failed';                 // and the browser says nothing of it
old.transport = { state: 'failed' };
await until(() => ada.made.length > made);
await until(() => ada.to('ben').gen);
const { gen } = ada.to('ben');
const first = performance.now();
const said = () => words('ben', 'offer').filter(([, body]) => body.data.gen === gen)
    .map(([, body]) => body.data.try || 0);
await until(() => said().includes(2));
const lost = said();
const took = performance.now() - first;
away = null;
const done = await until(() => vault.complete, 1000);
out([old.signalingState, lost, done, ada.made.length - made, took]);""")
    assert got[:4] == ["closed", [0, 0, 0, 1, 1, 1, 2], True, 1], got
    assert got[4] > 15000, got


@pytest.mark.parametrize("comes", [True, False])
def test_a_pair_whose_own_encryption_ended_before_it_was_ever_up_is_made_anew_but_not_without_end(comes):
    """``comes``: the third one comes up. Else ten are made, ever later, and the tile says that they are not reached."""
    got = run(LOST.replace("fast(10)", "fast(100)") + f"""
const real = Object.getPrototypeOf(window.RTCPeerConnection.prototype);
const {{ meets }} = real;
real.meets = () => {{}};
await join('ben');
const ada = await page(vault, 'ada');
await ada.joins();
let times = 0;
for (; times < 20; times += 1) {{
    const answered = () => ada.to('ben') && ada.to('ben').theirs && ada.to('ben').pc.signalingState === 'stable';
    if (!await until(answered)) break;
    const {{ pc }} = ada.to('ben');
    if ({str(comes).lower()} && times === 2) {{ real.meets = meets; pc.meets(); break; }}
    pc.goes('failed', 'failed');
    if (!await until(() => ada.to('ben') && ada.to('ben').pc !== pc, 600)) break;       // a minute
}}
out([times, await until(() => vault.complete, 300), !!ada.to('ben').unreachable]);""")
    assert got == ([2, True, False] if comes else [10, False, True]), got


def test_another_network_makes_a_connection_that_ended_at_once_also_just_after_the_last_one():
    """Else four seconds are waited between two."""
    got = run(LOST + """await join('ben', 'tom');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete);
await rest(300);
const begun = ada.made.length;
ada.to('ben').pc.goes('failed', 'failed');
await until(() => ada.made.length === begun + 1 && vault.complete);
ada.to('ben').pc.goes('failed', 'failed');
await rest(50);
const waits = ada.made.length - begun;
window.dispatchEvent({ type: 'offline' });
window.dispatchEvent({ type: 'online' });
const done = await until(() => ada.made.length === begun + 2, 180);
out([waits, done]);""")
    assert got == [1, True], got


def test_nothing_is_offered_into_a_network_that_is_gone_and_at_once_when_the_socket_opens():
    got = run(LOST + """await join('ben');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete);
await rest(300);
const made = ada.made.length;
const old = ada.to('ben').pc;
[old.mute, away, window.dockvaultSocketState] = [true, 'ben', 'closed'];
window.dispatchEvent({ type: 'offline' });
old.transport = { state: 'failed' };
await until(() => ada.made.length > made);
await rest(1000);
const offers = () => words('ben', 'offer').filter(([, body]) => body.data.gen === ada.to('ben').gen).length;
const gone = [offers(), ada.call.lost];
[away, window.dockvaultSocketState] = [null, 'open'];
window.dispatchEvent({ type: 'dockvault:socket', detail: { state: 'open' } });
await rest(100);
out([gone, offers(), await until(() => vault.complete && !ada.call.lost, 1500)]);""")
    assert got == [[1, True], 2, True]


def test_as_the_socket_opens_a_pair_that_is_down_is_offered_again_at_once():
    """The others are heard, so the call is not lost, and nobody waits out the three seconds."""
    got = run(LOST + """await join('ben', 'tom');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete);
await rest(300);
const { pc } = ada.to('ben');
[pc.mute, away] = [true, 'ben'];
pc.goes('disconnected');
const offers = () => words('ben', 'offer').length;
await until(() => offers() > 2);
const before = offers();
await until(() => offers() > before);           // one has only just gone: the next is due in three seconds
await rest(20);
const [gone, down] = [offers(), !ada.to('ben').connected];
window.dispatchEvent({ type: 'dockvault:socket', detail: { state: 'open' } });
const again = await until(() => offers() > gone, 120);
out([down, again, !!ada.call.lost, words('tom', 'offer').length, ada.to('ben').pc === pc]);""")
    assert got == [True, True, False, 1, True]


def test_pictures_turned_off_during_the_call_come_off_through_the_encrypted_side():
    got = run("""
const [ben] = await join('ben');
const ada = await page(vault, 'ada');
await ada.joins('video');
await until(() => vault.complete);
await vault.quiet();
const peer = ada.to('ben');
const before = peer.link.wants.video;
Object.assign(ada.config, { video: false, screen_share: false });
await rest(300);
ben.sends(ben.to('ada'), { type: 'restart' });
const off = await until(() => !peer.link.wants.video, 2000);
await vault.quiet();
out([before, off, ada.to('ben') === peer, peer.pc.lines[1].direction, peer.link.wants.audio, ada.direct]);""")
    assert got == ["camera as camera", True, True, "recvonly", "microphone 1 as microphone", []]


def test_another_picture_and_another_microphone_go_through_the_encrypted_side():
    got = run("""
await join('ben');
const ada = await page(vault, 'ada');
await ada.joins('video');
await until(() => vault.complete);
const wants = () => ({ ...ada.to('ben').link.wants });
const seen = [];
ada.call.screenBtn.click();
await until(() => ada.call.sharing && wants().video.startsWith('screen'), 2000);
seen.push(wants().video);
ada.call.screenBtn.click();
await until(() => wants().video.startsWith('camera'), 2000);
seen.push(wants().video);
const mic = ada.call.local.getAudioTracks()[0];
mic.on.ended();
await until(() => !wants().audio.startsWith(String(mic)), 2000);
seen.push(wants().audio);
const cam = ada.call.local.getVideoTracks()[0];
cam.on.ended();
await until(() => !wants().video, 2000);
seen.push(wants().video);
out([seen, ada.direct]);""")
    assert got == [["screen as screen", "camera as camera", "microphone 2 as microphone", None], []]


def test_the_check_runs_on_the_tiles_of_the_page():
    got = run("""
const [ben] = await join('ben');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete && ada.tile('ben'));
await vault.quiet();
const state = () => ada.call.stage.querySelector('.group-call-seal').dataset;
const before = state().state;
id('group-call-check').click();
await until(() => state().check === 'numbers');
const number = (tile) => (tile.querySelector('.call-check-number') || {}).textContent;
await until(() => number(ada.tile('ben')) && number(ben.tile(ada.id)));         // ben's page shows them a moment later
const same = [number(ada.tile('ben')) === number(ben.tile(ben.id)),
    number(ben.tile(ada.id)) === number(ada.tile('ada'))];
const press = ada.tile('ben').querySelector('.group-call-check-same');
await until(() => !press.disabled);
press.click();
await until(() => state().state === 'checked');
out([before, same, state().state, state().check]);""")
    assert got[:3] == ["not-checked", [True, True], "checked"]


def test_escape_puts_the_numbers_away_first_and_then_makes_the_call_small():
    got = run("""
const [ben] = await join('ben');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete);
await vault.quiet();
const { stage } = ada.call;
id('group-call-check').click();
await until(() => stage.querySelector('.group-call-seal').dataset.check === 'numbers');
const escape = () => {
    stage.listeners.keydown.forEach((f) => f({ key: 'Escape', preventDefault() {} }));
    return [stage.querySelector('.group-call-seal').dataset.check, ada.call.view];
};
out([escape(), escape()]);""")
    assert got == [["none", "full"], ["none", "mini"]]


# ---- a call that cannot be encrypted

def test_a_page_that_cannot_encrypt_takes_no_place_and_opens_no_microphone():
    got = run("""
const ada = await page(vault, 'ada');
ada.lacks = 'Not here.';
await ada.joins();
out([ada.toasts, ada.opened, ada.call, ada.made.length, ada.asked.filter(([, body]) => body).length]);""")
    assert got == [["Not here."], 0, None, 0, 0]


def test_what_a_page_sends_goes_through_the_worker_only_and_its_connections_are_made_for_that():
    got = run("""
await join('ben');
const ada = await page(vault, 'ada');
await ada.joins('video');
await until(() => vault.complete);
const start = ada.asked.find(([path, body]) => path === 'join' && body)[1];
const { stage } = ada.call;
out([start.media, typeof start.key, ada.made.length, ada.made.every((pc) => pc.config.certificates.length === 1),
     ada.made.some((pc) => pc.config.encodedInsertableStreams), ada.direct,
     stage.querySelectorAll('.group-call-seal').length, stage.querySelectorAll('.call-top-secure').length]);""")
    assert got == [{"v": 1}, "string", 1, True, True, [], 1, 1]             # the one sign is the check's own


@pytest.mark.parametrize("answer", ["null", "{ v: 2 }"])
def test_a_vault_that_answers_with_another_kind_of_call_gets_nothing_sent(answer):
    got = run(f"""
await join('ben');
const ada = await page(vault, 'ada');
ada.media = () => ({answer});
await ada.joins();
await until(() => asked(ada, 'leave') > 0, 1000);
out([ada.toasts, ada.toasts[0] === window.CallCrypto.OLD_PAGE, ada.call, asked(ada, 'leave'), ada.made.length]);""")
    assert got[1:] == [True, None, 1, 0], got[0]


# ---- the end

def test_a_call_that_stops_on_this_device_takes_the_microphone_back_leaves_and_says_so():
    got = run("""
await join('ben');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete);
const { call } = ada;
const mic = call.local.getAudioTracks()[0];
const { link } = ada.to('ben');
ada.mesh.stop('worker');
await until(() => asked(ada, 'leave') > 0, 1000);
out([ada.call, mic.readyState, link.secret, link.over, asked(ada, 'leave'), id('group-call-root'),
     document.querySelector('.call-ended').dataset.why, call.mesh.seal.over]);""")
    assert got == [None, "ended", None, True, 1, None, "worker", True]


@pytest.mark.parametrize("press", ["ada.mesh.stop('worker'); id('group-call-ended-again').click();",
                                   "was.sign.rejoin();"], ids=["after it stopped", "in the call"])
def test_joining_again_never_turns_on_what_was_turned_off(press):
    """Muted and with the camera off, and then Join again. Whoever was heard and seen is so again."""
    got = run("""
await join('ben', 'tom');
const ada = await page(vault, 'ada');
await ada.joins('video');
await until(() => vault.complete);
const again = async () => {
    const was = ada.call;
    PRESS
    await until(() => ada.call && ada.call !== was && ada.call.id && ada.call.stage && vault.complete);
    const { call } = ada;
    return [call.muted, call.camOn, call.local.getTracks().map((t) => [t.kind, t.enabled]),
        call.micBtn.getAttribute('aria-label'), call.camBtn.getAttribute('aria-label'), !!call.camBtn.hidden];
};
const open = await again();
ada.call.micBtn.click();
ada.call.camBtn.click();
await rest(20);
out([open, await again()]);""".replace("PRESS", press))
    assert got == [
        [False, True, [["audio", True], ["video", True]], "Mute", "Turn the camera off", False],
        [True, False, [["audio", False], ["video", False]], "Unmute", "Turn the camera on", False]]


@pytest.mark.parametrize("way", ["""
const was = window.apiRequest;
let no = true;
window.apiRequest = async (path, o) => {
    if (no && path.endsWith('/group-call') && o && o.body) { no = false; throw new Error('network'); }
    return was(path, o);
};
ada.mesh.stop('worker');
id('group-call-ended-again').click();                           // the vault is not reached
await until(() => !no && !ada.call);
await rest(20);
ada.toasts.length = 0;
await ada.joins('audio');""", """
ada.mesh.stop('worker');
const media = navigator.mediaDevices.getUserMedia;
let gives;
let asks = false;
navigator.mediaDevices.getUserMedia = async (what) => {
    asks = true;
    await new Promise((go) => { gives = go; });
    return media(what);
};
id('group-call-ended-again').click();
await until(() => asks);
window.GroupCalls._state.call.mesh.stop('worker');              // before the browser has given the microphone
gives();
await rest(20);
navigator.mediaDevices.getUserMedia = media;
id('group-call-ended-again').click();""", """
window.GroupCalls.end();
await until(() => !ada.call);
await rest(20);
await ada.joins('audio');"""], ids=["after a try that failed", "stopped twice", "from the card"])
def test_whoever_was_muted_is_muted_in_that_call_whichever_way_they_come_back(way):
    got = run("""
await join('ben', 'tom');
const ada = await page(vault, 'ada');
await ada.joins('video');
await until(() => vault.complete);
const { call } = ada;
call.micBtn.click();
call.camBtn.click();
await rest(20);""" + way + """
await until(() => ada.call && ada.call !== call && ada.call.id && ada.call.stage && vault.complete);
out([ada.call.muted, ada.call.camOn, ada.call.local.getTracks().filter((t) => t.enabled).length,
     ada.call.micBtn.getAttribute('aria-label')]);""")
    assert got == [True, False, 0, "Unmute"]


def test_a_video_call_that_stops_before_the_camera_is_there_is_joined_again_with_it():
    got = run("""
await join('ben', 'tom');
const ada = await page(vault, 'ada');
const media = navigator.mediaDevices.getUserMedia;
let gives = null;
navigator.mediaDevices.getUserMedia = async (what) => {
    await new Promise((go) => { gives = go; });
    return media(what);
};
ada.joins('video');
await until(() => gives);
window.GroupCalls._state.call.mesh.stop('worker');
gives();
await rest(20);
navigator.mediaDevices.getUserMedia = media;
id('group-call-ended-again').click();
await until(() => ada.call && ada.call.id && ada.call.stage && vault.complete);
out([ada.call.muted, ada.call.camOn]);""")
    assert got == [False, True]


def test_the_list_is_read_again_once_the_socket_is_back():
    """Who is out of step is told on the socket alone. Mutation: a word lost with it is missed until the next change."""
    got = run("""
await join('ben', 'tom');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete);
let reads = 0;
const { list } = ada.mesh;
const read = list.on.read;
list.on.read = () => { reads += 1; return read(); };
await rest(20);
const before = reads;
window.dispatchEvent({ type: 'dockvault:catch-up' });
await rest(50);
out([before, reads, vault.complete]);""")
    assert got == [0, 1, True]


# A call through a media server, as far as the page looks at it. ``more``: how its room stands.
SERVED = """
const ada = await page(vault, 'ada');
await ada.joins();
await vault.quiet();                                            // its first list is taken
await until(() => vault.places.length < 2 || vault.complete);
const them = new Map(ada.mesh.each.map((one) => [one.name, { state: { mic: true, cam: false, screen: false },
    stream: new MediaStream(), shows: {}, late: 0 }]));
const room = { state: 'again', lost: true, goneAt: -Infinity, out: new Map(), paused: false, holds: 1, unsent: false,
    of: (name) => them.get(name), has: () => true, secret: { without: 0 }, close() {}, sends() {} };
const { call } = ada;
ada.mesh.room = room;
ada.mesh.arrived(room);
"""


@pytest.mark.parametrize("others", ["", "await join('ben', 'tom');"], ids=["alone", "with_others"])
def test_a_page_that_never_reaches_the_media_server_says_so_and_gives_up_unless_that_server_is_gone(others):
    got = run(others + SERVED + """
fast(100);
ada.mesh.page.changed();                                        // as a room says that it is entered again
await until(() => call.lost);
const lost = call.lost;
const goes = setInterval(() => { room.goneAt = performance.now(); }, 1);
await rest(900);                                                // ninety seconds
clearInterval(goes);
const waits = !!ada.call;
await until(() => !ada.call);
out([lost, waits, ada.call, ada.toasts]);""")
    assert got == [True, True, None, ["The call ended: the connection was lost."]]


def test_a_call_through_the_media_server_says_what_is_wrong_also_while_it_is_small():
    got = run("await join('ben', 'tom');" + SERVED + """
const docked = [];
window.CallDock = { show: (owner, stage, info) => docked.push(info), clear() {} };
const said = () => call.sign.aloud.textContent;
const there = document.body.contains(call.sign.aloud);          // before anything is wrong
Object.assign(room, { state: 'on', lost: false });
call.view = 'mini';
ada.mesh.page.changed();
const good = [docked.at(-1).trouble, said()];
room.paused = true;
ada.mesh.page.changed();
const paused = [docked.at(-1).trouble, said()];
Object.assign(room, { paused: false, unsent: true });
ada.mesh.page.changed();
const unsent = docked.at(-1).trouble;
// Staying signed in counts it for a while after it was lost, as with a direct connection.
call.lastLinked = 0;
await until(() => call.lastLinked > 0);
room.state = 'again';
const linked = window.GroupCalls.connected();
// Who shows a screen is told before the browser asks which one.
Object.assign(room, { state: 'on', unsent: false });
them.get(ada.mesh.each[0].name).state.screen = true;
let asked = 0;
navigator.mediaDevices.getDisplayMedia = async () => { asked += 1; throw new Error('no'); };
call.screenBtn.click();
await rest(20);
await window.GroupCalls.reset();
out([good, paused, unsent, linked, asked, ada.toasts.at(-1).includes('is showing their screen'),
     there, document.body.contains(call.sign.aloud)]);""")
    nobody = "Paused: waiting for new keys. Nobody hears you."
    assert got == [["", ""], [nobody, nobody], "What you send does not go out. The others may not hear you.", True, 0,
                   True, True, False]


def test_leaving_forgets_the_keys():
    got = run("""
await join('ben');
const ada = await page(vault, 'ada');
await ada.joins();
await until(() => vault.complete);
const { link } = ada.to('ben');
const { mesh } = ada;
await window.GroupCalls.end();
out([ada.call, link.secret, link.over, mesh.seal.over, id('group-call-root'), id('group-call-ended')]);""")
    assert got == [None, None, True, True, None, None]


def test_a_join_that_is_refused_forgets_the_keys_too():
    got = run("""
await join('ben');
const ada = await page(vault, 'ada');
let mesh = null;
ada.before = async () => {
    ({ mesh } = ada);
    throw Object.assign(new Error('The call is full.'), { status: 409 });
};
await ada.joins();
out([ada.toasts, ada.call, mesh.over, mesh.seal.over]);""")
    assert got == [["The call is full."], None, True, True]
