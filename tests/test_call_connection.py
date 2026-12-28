"""How a call notices that its connection is lost, and what it shows (static/js/call_connection.js), run in Node.

- Nothing arriving for two seconds is a lost connection, one second while the device or the app's socket says so too;
  after one second of silence the other side is asked, once, for a sign of life.
- A device going offline, coming back or changing networks is told at once; a new guess of the network's speed is not.
- An answered sign of life counts for a person without a microphone; a connection that carries no sound is noticed.
- An offer for another network names the addresses this device has there, and waits a moment for them at most. They
  rank above those of the network before, as the other browser tries no way below the one it uses for a while.
- A connection is made anew at once the first time, then ever later, and not without end.
- The panel says the connection is lost, for how long, and is read out once, not every second.
The two kinds of calls act on it in real browsers in tests/test_ui_calls_reconnect.py.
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
const fs = require('fs');
const vm = require('vm');
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
globalThis.window = globalThis;
globalThis.document = document;
const heard = {};
window.addEventListener = (t, fn) => { (heard[t] = heard[t] || []).push(fn); };
window.removeEventListener = (t, fn) => { heard[t] = (heard[t] || []).filter((f) => f !== fn); };
const tell = (t, e) => (heard[t] || []).slice().forEach((fn) => fn(e || {}));
const link = { type: 'wifi', on: [], addEventListener(t, fn) { this.on.push(fn); },
               removeEventListener(t, fn) { this.on = this.on.filter((f) => f !== fn); } };
Object.defineProperty(globalThis, 'navigator', { value: { onLine: true, connection: link }, configurable: true });
vm.runInThisContext(fs.readFileSync('static/js/call_connection.js', 'utf8'), { filename: 'call_connection.js' });
const N = window.CallConnection;
const report = (...rows) => new Map(rows.map((r, i) => [i, r]));
const path = (n) => report({ type: 'transport', bytesReceived: n });
const out = (o) => console.log(JSON.stringify(o));
"""


def _node(script):
    node = shutil.which("node")
    if not node:
        if os.environ.get("CI"):
            pytest.fail("Node.js is needed for this test in CI")
        pytest.skip("Node.js is not installed")
    r = subprocess.run([node, "-"], input=PRELUDE + script, capture_output=True, text=True, encoding="utf-8",
                       cwd=ROOT, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_the_times_a_call_goes_by():
    """Lost within about two seconds, and given up before the vault ends a call whose side is silent (by how much:
    tests/test_call_reconnect_steps.py)."""
    from app.core import calls
    got = _node("""
out([N.POLL_MS, N.PROBE_MS, N.DOUBT_MS, N.STALL_MS, N.GIVE_UP_MS, N.UNANSWERED_MS, N.UNCONNECTED_MS]);""")
    poll, probe, doubt, stall, give_up, unanswered, unconnected = got
    assert stall + poll <= 2500 and doubt < stall and probe < stall
    assert unanswered < unconnected < give_up < calls.STALE_SECONDS * 1000


def test_silence_is_counted_from_the_last_thing_that_arrived_and_one_sign_of_life_is_asked_for():
    got = _node("""
let asked = 0;
const f = N.flow(() => { asked += 1; });
const seen = [];
const at = (now, bytes) => { f.note(path(bytes), now); seen.push([now, f.silent(now), asked]); };
at(10000, 100); at(10500, 200); at(11000, 200); at(11500, 200); at(12000, 200); at(12500, 200);
at(13000, 201); at(13500, 201); at(14000, 201);
// Connected, and lost before anything more arrived: just as silent, and nothing that came since.
let askedToo = 0;
const g = N.flow(() => { askedToo += 1; });
const unread = g.silent(5000);
g.note(path(700), 5000); g.note(path(700), 5500); g.note(path(700), 7000);
out({ seen, since: [f.cameSince(12999), f.cameSince(13000)],
      early: [unread, g.silent(7000), askedToo, g.cameSince(0)] });
""")
    assert got["seen"] == [[10000, 0, 0], [10500, 0, 0], [11000, 500, 0], [11500, 1000, 1], [12000, 1500, 1],
                           [12500, 2000, 1], [13000, 0, 1], [13500, 500, 1], [14000, 1000, 2]]
    assert got["early"] == [0, 2000, 1, False]
    assert got["since"] == [True, False]


def test_what_arrived_is_read_from_the_path_or_its_pairs_or_the_sound_itself():
    got = _node("""
const pair = (n) => ({ type: 'candidate-pair', bytesReceived: n });
const rtp = (n) => ({ type: 'inbound-rtp', bytesReceived: n });
const counted = [N.received(report({ type: 'transport', bytesReceived: 7 }, pair(5), rtp(3))),
                 N.received(report(pair(5), pair(2), rtp(3))), N.received(report({ type: 'transport' }, null)),
                 N.received(null)];
// A path the browser let go takes its count with it: fewer than before is not an arrival, more than that is one.
const f = N.flow(() => {});
f.note(report(pair(100), rtp(10)), 0); f.note(report(pair(200), rtp(20)), 1000);
f.note(report(pair(5), rtp(20)), 2000); const fewer = f.silent(2000);
f.note(report(pair(6), rtp(20)), 2500); const more = f.silent(2500);
// Only the sound's count goes up (a browser that counts nothing of the path).
f.note(report(pair(6), rtp(21)), 4000);
// A browser that counts nothing of what arrives says nothing about silence; once it counts, it is judged by that.
const quiet = report({ type: 'transport' }, { type: 'inbound-rtp', jitter: 0.01 });
let asked = 0;
const b = N.flow(() => { asked += 1; });
b.note(quiet, 0); b.note(quiet, 9000);
const blind = [b.silent(9000), b.cameSince(8999), asked];
b.note(path(5), 10000); b.note(path(5), 12000);
const sees = [b.silent(12000), b.cameSince(8999), asked];
out({ blind, sees, counted, fewer, more, sound: f.silent(4000) });
""")
    assert got["counted"] == [dict(path=7, media=3, sound=0, counted=True),
                              dict(path=7, media=3, sound=0, counted=True),
                              dict(path=0, media=0, sound=0, counted=False),
                              dict(path=0, media=0, sound=0, counted=False)]
    assert got["blind"] == [0, True, 0] and got["sees"] == [2000, False, 1]
    assert (got["fewer"], got["more"], got["sound"]) == (1000, 0, 0)


def test_a_sign_of_life_asked_for_is_answered_and_every_word_of_the_other_page_counts_as_one():
    """Without a microphone nothing arrives but these words, and Firefox counts neither them nor their receipts."""
    got = _node("""
const said = [];
const channel = { readyState: 'open', send: (t) => said.push(JSON.parse(t).t) };
const words = ['{"t":"ping"}', '{"t":"pong"}', '{"t":"state","mic":true}', 'x', '7', 'null'];
const read = words.map((t) => N.word(channel, t));
const closed = N.word({ readyState: 'closing', send() { said.push('late'); } }, '{"t":"ping"}');
let asked = 0;
const f = N.flow(() => { asked += 1; });
const seen = [];
for (let now = 0; now <= 60000; now += 500) {
    f.note(path(9), now);
    if (now && now % 1500 === 0) f.came(now);
    seen.push(f.silent(now));
}
f.note(path(9), 63000);
out({ said, read: read.map((m) => m && m.t), closed: closed.t, longest: Math.max(...seen), asked,
      then: f.silent(63000) });
""")
    assert got["said"] == ["pong"] and got["closed"] == "ping"
    assert got["read"] == ["ping", "pong", "state", None, None, None]
    assert got["longest"] == 1000 and got["asked"] == 41 and got["then"] == 3000


def test_a_connection_that_is_up_and_carries_no_sound_is_told_from_one_whose_microphone_is_off():
    got = _node("""
const f = N.flow(() => {});
let packets = 0;
let bytes = 0;
let now = 0;
const run = (ms, sound, due) => {
    let last = 0;
    for (const end = now + ms; now < end;) {
        now += 500; bytes += 50; packets += sound ? 25 : 0;
        const pic = { type: 'inbound-rtp', kind: 'video', packetsReceived: bytes, bytesReceived: bytes };
        f.note(report({ type: 'transport', bytesReceived: bytes }, pic,
                      { type: 'inbound-rtp', kind: 'audio', packetsReceived: packets }), now);
        last = f.unheard(now, due);
    }
    return last;
};
out({ speaks: run(9000, true, true), off: run(60000, false, false), on: run(4000, false, true),
      goes: run(4000, false, true), back: run(500, true, true), silent: f.silent(now), limit: N.SOUND_MS,
      uncounted: (() => { const g = N.flow(() => {}); let last = 0;
          for (let t = 0; t < 9000; t += 500) { g.note(report({ type: 'codec' }), t); last = g.unheard(t, true); }
          return last; })() });
""")
    assert (got["speaks"], got["off"], got["back"], got["silent"], got["uncounted"]) == (0, 0, 0, 0, 0)
    assert got["on"] < got["limit"] <= got["goes"]


def test_a_connection_is_made_anew_at_once_then_ever_later_and_not_without_end():
    got = _node("""
const made = (theirs) => {
    const r = N.renewals(N.RENEW_MOST);
    const at = [];
    for (let now = 0; now <= 600000; now += 100) if (r.due(now, theirs) === 0) { r.made(now); at.push(now / 1000); }
    return { at, after: r.due(700000, theirs), r };
};
const mine = made(false);
const theirs = made(true);
const two = N.renewals(Infinity);
for (let k = 0; k < 50; k += 1) two.made(k * 8000);
mine.r.again();
const button = mine.r.due(700000);
// One that stood is not counted on: a call of an hour is not stopped at its eleventh change of network.
const long = N.renewals(N.RENEW_MOST);
let refused = 0;
for (let k = 0; k < 40; k += 1) {
    if (long.due(k * 60000) > 0) refused += 1;
    long.made(k * 60000);
    long.stands(k * 60000 + 500, true); long.stands(k * 60000 + 3500, true);
}
const short = N.renewals(N.RENEW_MOST);
short.made(0); short.stands(500, true); short.stands(2000, false); short.stands(2500, true);
short.stands(5400, true);
short.made(6000);
out({ mine: mine.at, over: mine.after === Infinity, theirs: theirs.at, button, refused, short: short.due(6000),
    two: two.due(400000) });
""")
    assert got["mine"] == [0, 1, 3, 7, 15, 23, 31, 39, 47, 55] and got["over"]
    # The other side's are taken in half the time, so that one it made in time is never refused; and always at last.
    assert got["theirs"][:6] == [0, 0.5, 1.5, 3.5, 7.5, 11.5] and 140 < len(got["theirs"]) < 160
    assert got["button"] == 0 and got["refused"] == 0 and got["short"] == 2000
    assert got["two"] == 0          # a call between two waits, and is given up as a whole


def test_the_offer_for_another_network_names_the_addresses_there():
    """As browsers do it: the search begins after the text is taken, Firefox says "complete" of the one before until
    then, and an empty address is the end for one line only. An offer that goes before the first address is found lets
    a packet from there come first."""
    got = _node("""
const browser = (found, ends) => {
    const all = new Set();
    const pc = {
        iceGatheringState: 'complete', localDescription: { sdp: 'old' }, asked: [], heard: all,
        addEventListener: (t, fn) => { if (t === 'icecandidate') all.add(fn); },
        removeEventListener: (t, fn) => { all.delete(fn); },
        createOffer: async (how) => { pc.asked.push(how); return { sdp: 'new' }; },
        setLocalDescription: async (d) => {
            pc.localDescription = d;
            const tell = (candidate) => all.forEach((fn) => fn({ candidate }));
            found.forEach(([ms, one]) => setTimeout(() => {
                pc.iceGatheringState = 'gathering';
                pc.localDescription = { sdp: `${pc.localDescription.sdp} ${one}`.trim() };
                tell({ candidate: one });
            }, ms));
            if (ends) setTimeout(() => { pc.iceGatheringState = 'complete'; tell(null); }, ends);
        },
    };
    return pc;
};
(async () => {
    const went = [];
    for (const pc of [browser([[5, 'a'], [10, ''], [30, 'b']], 40), browser([[5, 'a'], [2000, 'far']], 0),
                      browser([], 5)]) {
        const at = performance.now();
        await N.newAddresses(pc);
        went.push([pc.localDescription.sdp, performance.now() - at, pc.asked, pc.heard.size]);
    }
    const broken = browser([], 0);
    broken.setLocalDescription = async () => { throw new Error('closed'); };
    const said = await N.newAddresses(broken).then(() => 'made', (e) => e.message);
    out({ went, broken: [said, broken.heard.size] });
    process.exit(0);
})();
""")
    whole, held_up, none = got["went"]
    assert whole[0] == "new a b" and whole[1] < 290, got
    assert held_up[0] == "new a" and 290 <= held_up[1] < 1500, got
    assert none[0] == "new" and none[1] < 290, got
    assert all(asked == [{"iceRestart": True}] and left == 0 for _text, _ms, asked, left in got["went"])
    assert got["broken"] == ["closed", 0]


RANKS = """
const text = (name, ranks) => ['v=0', `a=ice-ufrag:${name}`, 'a=remote-candidates:1 192.0.2.9 2122252543',
    ...ranks.map((r, i) => `a=candidate:${i} 1 udp ${r} 192.0.2.${i} 5000 typ host generation 0 ufrag ${name}`),
    ''].join('\\r\\n');
const alone = (r, i = 0) => `candidate:${i} 1 UDP ${r} 192.0.2.${i} 5000 typ host`;
const of = (said) => Array.from(said.matchAll(/candidate:\\S+ \\d+ \\S+ (\\d+) /g), (m) => Number(m[1]));
"""


# What browsers say, the best first: this device's address on two adapters, over TCP, behind a router, of a relay.
@pytest.mark.parametrize("before, after", [
    pytest.param([2122252543, 2105524479, 1686052863, 92217343], [2122187007, 2105458943, 1685987327, 92216831],
                 id="firefox"),
    pytest.param([2122262783, 2122260223, 1518283007, 1686052607, 41885695], [2122194687, 1518217471, 41885439],
                 id="chromium"),
    pytest.param([2122260223], [1686052607, 41885439, 8331263], id="to a network that translates"),
])
def test_the_addresses_of_another_network_rank_above_those_before_in_the_order_of_the_browser(before, after):
    got = _node(RANKS + f"const [before, after] = [{before}, {after}];" + """
const pc = {};
const first = N.ranked(pc, text('one', before));
const later = N.ranked(pc, text('two', after));
out({ first: of(first), later: of(later), again: N.ranked(pc, text('two', after)) === later,
    late: of(N.ranked(pc, alone(before[0]), 'one')), alone: after.map((r) => of(N.ranked(pc, alone(r), 'two'))[0]),
    other: of(N.ranked({}, text('two', after))),
    // Nothing but the ranks is another one: put back, the text is what the browser said.
    same: after.reduce((t, r, i) => t.replace(` ${of(later)[i]} `, ` ${r} `), later) === text('two', after) });
""")
    assert min(got["later"]) > max(got["first"]), got
    order = [sorted(range(len(ranks)), key=ranks.__getitem__) for ranks in (before, after)]
    assert [sorted(range(len(r)), key=r.__getitem__) for r in (got["first"], got["later"])] == order, got
    assert len(set(got["first"])) == len(before) and len(set(got["later"])) == len(after), got
    # Said again, or by itself, an address has the rank it had; and each connection counts its own searches.
    assert got["again"] and got["late"] == got["first"][:1] and got["alone"] == got["later"] and got["same"], got
    assert max(got["other"]) < min(got["later"]), got
    # A way nobody named, learned from a packet, stands above all of them: Firefox and Chromium give it these. One that
    # goes by the other browser's own relay stands below all of them (Firefox, Chromium).
    assert max(92217343, 58662911) < min(got["first"]) and max(got["later"]) < min(1853751551, 1845501695), got


def test_an_address_said_without_the_name_of_its_search_belongs_to_the_text_of_now():
    got = _node(RANKS + """
const pc = { localDescription: { sdp: text('one', []) } };
const first = of(N.ranked(pc, alone(2122252543)))[0];
pc.localDescription = { sdp: text('two', []) };
out([first, of(N.ranked(pc, alone(2122187007)))[0], of(N.ranked(pc, text('two', [2122187007])))[0],
    N.ranked(pc, '', 'two'), N.ranked({}, alone(5)).length > 0]);
""")
    assert got[0] < got[1] == got[2] and got[3:] == ["", True], got


# What a browser counts of a connection: the way in use goes to an address of this kind. Chromium names the way at the
# connection, Firefox at the pair.
READING = """
const reading = (kind, firefox) => new Map([
    ['T', { id: 'T', type: 'transport', bytesReceived: 5, ...(firefox ? {} : { selectedCandidatePairId: 'P' }) }],
    ['Q', { id: 'Q', type: 'candidate-pair', remoteCandidateId: 'M', ...(firefox ? { selected: false } : {}) }],
    ['P', { id: 'P', type: 'candidate-pair', remoteCandidateId: 'R', ...(firefox ? { selected: true } : {}) }],
    ['R', { id: 'R', type: 'remote-candidate', candidateType: kind }],
    ['M', { id: 'M', type: 'remote-candidate', candidateType: kind === 'prflx' ? 'host' : 'prflx' }],
].filter(([id]) => kind || id === 'T' || id === 'M'));
"""


@pytest.mark.parametrize("firefox", [False, True], ids=["chromium", "firefox"])
def test_from_a_way_nobody_named_the_next_addresses_are_raised_above_it(firefox):
    """Behind a router that translates, or with a packet that came before the name, the way in use has a rank that no
    page wrote. Named addresses of the next network that rank below it would be left alone for two and a half seconds."""
    got = _node(RANKS + READING + f"const firefox = {json.dumps(firefox)};" + """
const [theirs, pc] = [{}, {}];
const flow = N.flow();
const says = (name) => N.ranked(theirs, text(name, [2122252543, 1686052863]));
const hears = (name) => { const said = says(name); return [of(said), of(N.raised(pc, said))]; };
const first = hears('a');
flow.note(reading('host', firefox), 0, pc);
const plain = hears('b');
flow.note(reading('prflx', firefox), 500, pc);
const again = hears('b');                           // a search heard before stays where it was
flow.note(reading(null, firefox), 1000, pc);        // no way in use for a moment: what was last seen still counts
const away = hears('c');
const one = { candidate: N.ranked(theirs, alone(1686052863), 'c'), usernameFragment: 'c', sdpMid: '0' };
const late = N.raisedOne(pc, one);
flow.note(reading('host', firefox), 1500, pc);
const later = hears('d');
// Not raised: a connection whose way goes to an address with a name; and what no page of ours wrote.
const others = ['host', 'srflx', 'relay'].map((kind) => {
    const it = {};
    flow.note(reading(kind, firefox), 2000, it);
    return N.raised(it, says('a')) === says('a');
});
const old = text('old', [2122252543, 92217343]);
out({ first, plain, again, away, later, others, late: of(late.candidate)[0] === away[1][1], rest: late.sdpMid,
    old: N.raised(pc, old) === old, none: [null, { candidate: '' }, { candidate: 5 }].map((c) => N.raisedOne(pc, c)),
    same: N.raised(pc, says('c')).replace(/ \\d{9,10} /g, ' ') === says('c').replace(/ \\d{9,10} /g, ' ') });
""")
    for heard in ("first", "plain", "again"):
        assert got[heard][0] == got[heard][1], got
    # Above what Firefox and Chromium give an address that nobody named, in the order they came, and valid.
    assert min(got["away"][1]) > max(1853751551, 1853824767) and got["away"][1][0] > got["away"][1][1], got
    assert max(got["away"][1]) < min(got["later"][1]) <= max(got["later"][1]) < 2 ** 31, got
    assert got["others"] == [True] * 3 and got["old"], got
    assert got["none"] == [None, {"candidate": ""}, {"candidate": 5}], got
    assert got["late"] and got["rest"] == "0" and got["same"], got


def test_raised_ranks_stay_valid_however_often_a_device_changes_networks():
    got = _node(RANKS + READING + """
const [theirs, pc] = [{}, {}];
N.flow().note(reading('prflx', false), 0, pc);
const all = [];
for (let i = 0; i < 3000; i += 1) all.push(of(N.raised(pc, N.ranked(theirs, text(`s${i}`, [2147483647, 1])))));
let falls = 0;
all.forEach((ranks, i) => { if (i && ranks[1] <= all[i - 1][0]) falls += 1; });
out({ most: Math.max(...all.flat()), least: Math.min(...all.flat()), falls });
""")
    assert 111 * 2 ** 24 <= got["least"] and got["most"] < 2 ** 31 and got["falls"] < 30, got


def test_ranks_stay_valid_however_often_a_device_changes_networks():
    got = _node(RANKS + """
const pc = {};
const all = [];
for (let i = 0; i < 3000; i += 1) all.push(of(N.ranked(pc, text(`s${i}`, [2147483647, 1]))));
let falls = 0;
all.forEach((ranks, i) => { if (i && ranks[1] <= all[i - 1][0]) falls += 1; });
out({ most: Math.max(...all.flat()), least: Math.min(...all.flat()), falls });
""")
    assert 6 * 2 ** 24 < got["least"] and got["most"] < 110 * 2 ** 24 and got["falls"] == 3, got


def test_a_sign_of_life_that_could_not_be_asked_for_yet_is_asked_for_at_the_next_reading_and_once():
    got = _node("""
const said = [];
let may = false;
const f = N.flow(() => { said.push(may); return may; });
const still = new Map([[1, { type: 'transport', bytesReceived: 5 }]]);
f.note(still, 0);
for (let t = 500; t <= 2000; t += 500) f.note(still, t);
may = true;
for (let t = 2500; t <= 4000; t += 500) f.note(still, t);
const sent = [];
const channel = (readyState) => ({ readyState, send: (t) => sent.push(JSON.parse(t).t) });
const ask = (state, waits, open) => [N.asks({ iceConnectionState: state }, channel(open), waits), sent.splice(0)];
out({ said, up: ask('connected', false, 'open'), done: ask('completed', false, 'open'),
    waits: ask('connected', true, 'open'), tries: ask('checking', false, 'open'),
    closed: ask('connected', false, 'closed') });
""")
    assert got["said"] == [False, False, False, True], got
    assert got["up"] == got["done"] == [True, ["ping"]], got
    assert got["waits"] == got["tries"] == [False, []] and got["closed"] == [True, []], got


def test_the_wait_for_a_connection_ends_as_soon_as_this_page_closes_it():
    got = _node("""
(async () => {
    const pc = { closed: 0, close() { this.closed += 1; } };
    const other = { close() {} };
    const never = new Promise(() => {});
    const how = (p) => p.then((v) => v, (e) => e.message);
    const waits = [how(N.of(pc, never)), how(N.of(other, Promise.resolve('yes'))),
                   how(N.of(other, Promise.reject(new Error('no'))))];
    N.shut(pc);
    out({ said: await Promise.all(waits), after: await how(N.of(pc, never)), closed: pc.closed });
})();
""")
    assert got == {"said": ["closed", "yes", "no"], "after": "closed", "closed": 1}


def test_the_device_and_the_socket_are_listened_to_until_the_call_is_over():
    got = _node("""
let now = 1000;
Object.defineProperty(globalThis, 'performance', { value: { now: () => now }, configurable: true });
const told = [];
const stop = N.watch({ lost: () => told.push('lost'), back: () => told.push('back'), doubt: () => told.push('doubt'),
                       socket: () => told.push('socket') });
const step = (what) => { now += 1000; const n = told.length; what(); return told.slice(n); };
const change = (type) => { link.type = type; link.on.slice().forEach((fn) => fn()); };
const socket = (state) => tell('dockvault:socket', { detail: { state } });
const steps = {
    offline: step(() => tell('offline')), online: step(() => tell('online')),
    faster: step(() => change('wifi')), mobile: step(() => change('cellular')), none: step(() => change('none')),
    closed: step(() => socket('closed')), error: step(() => socket('error')), open: step(() => socket('open')),
    connecting: step(() => socket('connecting')),
    // A phone that leaves the house says both at once: back once, not twice.
    together: step(() => { tell('online'); now += 20; change('wifi'); change('cellular'); }),
};
stop();
steps.after = step(() => { tell('offline'); tell('online'); change('wifi'); socket('closed'); });
out(steps);
""")
    assert got == {"offline": ["lost"], "online": ["back"], "faster": [], "mobile": ["back"], "none": [],
                   "closed": ["doubt"], "error": ["doubt"], "open": ["socket"], "connecting": [],
                   "together": ["back"], "after": []}


def test_the_panel_counts_the_time_and_is_read_out_once_when_lost_and_once_when_back():
    got = _node("""
const p = N.lostPanel();
const said = document.body.children[0];
const words = [];
const set = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Object.getPrototypeOf(said)), 'textContent');
Object.defineProperty(said, 'textContent', { get() { return set.get.call(this); },
    set(v) { words.push(v); set.set.call(this, v); } });
const before = p.node.hidden;
const times = [0.2, 1.4, 59.9, 61, 600].map((s) => { p.show(s); return p.time(); });
const shown = [p.node.hidden, p.node.textContent];
p.hide(); p.hide();
const after = p.node.hidden;
const live = [said.getAttribute('role'), said.getAttribute('aria-live')];
const quiet = Array.from(p.node.querySelectorAll('[aria-hidden="true"]')).map((n) => n.className);
p.remove();
out({ before, times, shown, words, after, live, quiet, left: document.body.children.length });
""")
    assert got["before"] is True and got["after"] is True and got["left"] == 0
    assert got["times"] == ["0:00", "0:01", "0:59", "1:01", "10:00"]
    assert got["shown"] == [False, "Connection lost.Reconnecting...10:00"]
    assert got["words"] == ["Connection lost. Reconnecting...", "Connected again."]
    assert got["live"] == ["alert", "assertive"] and got["quiet"] == ["call-lost-spin", "call-lost-time"]
