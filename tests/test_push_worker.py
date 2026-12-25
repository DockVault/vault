"""The service worker shows the notices pushed to the browser and opens the vault on a click (static/js/download-sw.js,
the push and notificationclick listeners).

The SHIPPED worker is run as it is under Node, in a context of its own: synthetic push events (what the browser
hands the worker when a notice arrives) and clicks on the notice it showed are given to the worker's own listeners,
and what it showed, focused, told or opened is recorded. So:

  * every push shows a notice (a browser requires it): what the server sends as it is (title, words, the tag that
    replaces an earlier notice, the address to open), and anything it cannot read in general words;
  * a call's notice asks to be seen (and rings again under its tag); a message's replaces the last quietly; a ring
    answered or declined on another device is replaced under its tag without a sound;
  * no control or direction characters, nothing longer than its bounds, only a tag and an address of the shapes the
    server sends (an address of this origin);
  * a click focuses a tab of the vault and tells it which conversation to open, or opens the vault there; a tab of
    another origin is never told, and an address that is not one of the vault's opens the front page;
  * a tab whose page does not answer within 2.5 seconds is loaded anew on the conversation, at an address with a query
    of its own; only a tab asked and silent is loaded so, and a new window is the last way;
  * what was read on another device shows nothing: the notices of its messages are closed, and only those (not a call's,
    missed or ringing, not a notice made after the reading, not another conversation's); the worker says that it can
    when the page asks.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import _page_files as pf

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "static" / "js" / "download-sw.js"
CID = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const listeners = {};
const shown = [];
const said = [];
let windows = [];
let screen = [];
const opened = [];
let openRefused = false;
// The worker's wait for a page's answer is recorded and cut short; any other timer runs as asked.
const waits = [];
const shortWait = (fn, ms) => {
    if (ms === 2500) { waits.push(ms); return setTimeout(fn, 1); }
    return setTimeout(fn, ms);
};
class FakeChannel {
    constructor() {
        const port1 = { onmessage: null, closed: false, close() { this.closed = true; } };
        this.port1 = port1;
        this.port2 = { postMessage: (m) => { if (port1.onmessage && !port1.closed) port1.onmessage({ data: m }); } };
    }
}
const worker = {
    self: {
        addEventListener: (type, fn) => { listeners[type] = fn; },
        skipWaiting: () => {},
        location: { origin: 'https://vault.example' },
        registration: { showNotification: async (title, options) => { shown.push({ title, options }); },
                        getNotifications: async () => screen },
        clients: {
            claim: async () => {},
            matchAll: async (q) => { said.push({ matchAll: q }); return windows; },
            openWindow: async (url) => { if (openRefused) throw new TypeError('not allowed'); opened.push(url); },
        },
    },
    setTimeout: shortWait, clearTimeout, MessageChannel: FakeChannel, Date, Response: class {}, ReadableStream, URL,
};
new vm.Script(fs.readFileSync(process.argv[2], 'utf8'), { filename: 'download-sw.js' }).runInNewContext(worker);

const push = async (data, raw) => {
    let waited = null;
    const event = {
        data: data === undefined ? null : { json: () => { if (raw) throw new SyntaxError('not JSON'); return data; } },
        waitUntil: (p) => { waited = p; },
    };
    listeners.push(event);
    await waited;
    return shown[shown.length - 1];
};

const click = async (url, list) => {
    windows = list;
    let waited = null;
    let closed = false;
    listeners.notificationclick({ notification: { data: { url }, close: () => { closed = true; } },
                                  waitUntil: (p) => { waited = p; } });
    await waited;
    return closed;
};

// A window of the vault. ``live``: its page answers on the port (static/js/push.js). ``loadable``: the worker may load
// it anew (a page it controls, still there).
const tab = (url, log, { live = true, loadable = true, answer = 'dv-notice-taken' } = {}) => ({
    url,
    focus: async () => { log.push(['focus', url]); },
    postMessage: (m, ports) => {
        log.push(['message', url, m]);
        if (live && ports && ports[0]) ports[0].postMessage({ type: answer });
    },
    navigate: async (to) => {
        if (!loadable) throw new TypeError('not controlled');
        log.push(['navigate', url, to]);
        return null;
    },
});

const CID = process.argv[3];
const out = {};
(async () => {
    out.message = await push({ v: 1, kind: 'message', title: 'ada', body: 'New message', tag: 'chat-' + CID,
                               url: '/#chat=' + CID, ring: false });
    out.ring = await push({ v: 1, kind: 'ring', title: 'ada', body: 'Incoming call', tag: 'call-' + CID,
                            url: '/#chat=' + CID, ring: true });
    out.answered = await push({ v: 1, kind: 'answered', title: 'ada', body: 'Answered on another device',
                                tag: 'call-' + CID, url: '/#chat=' + CID, ring: false });
    out.declined = await push({ v: 1, kind: 'declined', title: 'ada', body: 'Declined on another device',
                                tag: 'call-' + CID, url: '/#chat=' + CID, ring: false });
    out.room = await push({ v: 1, kind: 'missed', title: 'Team Vault', body: 'Missed call in a secure room',
                            tag: 'room-call', url: '/', ring: false });
    out.ended_ring = await push({ v: 1, kind: 'ring', title: 'Team Vault', body: 'Incoming call',
                                  tag: 'ended-call-0123456789abcdef', url: '/', ring: true });
    out.ended_tags = [];
    for (const tag of ['ended-call', 'ended-call-', 'ended-call-0123456789ABCDEF', 'ended-call-0123456789abcde',
                       'ended-call-0123456789abcdef9', 'ended-call-' + CID]) {
        out.ended_tags.push((await push({ v: 1, kind: 'missed', title: 'Team Vault', body: 'Missed call', tag,
                                          url: '/', ring: false })).options.tag);
    }
    out.ended_message = await push({ v: 1, kind: 'message', title: 'Team Vault', body: 'New message',
                                     tag: 'ended-chat', url: '/', ring: false });
    const soon = { v: 1, kind: 'calendar_soon', title: 'Team Vault', body: 'You have an event in 10 minutes',
                   tag: 'calendar-soon', url: '/#calendar', ring: false };
    out.soon = await push(soon);
    out.soon_shapes = [];
    for (const other of [{ tag: 'calendar-' + CID }, { tag: 'calendar-soon2' }, { url: '/#calendar=' + CID }]) {
        const { options } = await push({ ...soon, ...other });
        out.soon_shapes.push([options.tag, options.data.url]);
    }
    out.invited = await push({ ...soon, kind: 'calendar_invited', title: 'ada', body: 'Invitation to an event',
                               tag: 'calendar-invited' });
    out.empty = await push(undefined);
    out.not_json = await push({}, true);
    out.unknown_kind = await push({ v: 1, kind: 'tell-me', title: 'x', body: 'y' });
    out.wrong_version = await push({ v: 2, kind: 'message', title: 'x', body: 'y' });
    out.hostile = await push({ v: 1, kind: 'message', title: '\u202eada\u0000' + 'x'.repeat(200),
                              body: 'New\u2066 message' + 'y'.repeat(300), tag: '<b>', url: 'https://evil.example/' });
    out.no_words = await push({ v: 1, kind: 'message', title: '\u200b', body: 'New message' });

    let log = [];
    out.closed = await click('/#chat=' + CID, [tab('https://evil.example/x', log), tab('https://vault.example/', log)]);
    out.click_tab = log;
    log = [];
    await click('https://evil.example/', [tab('https://vault.example/#vaults', log)]);
    out.click_other_url = log;
    await click('/#chat=' + CID, []);
    await click('javascript:alert(1)', []);
    out.opened = opened.slice();

    const tapped = async (url, made) => { const l = []; await click(url, made(l)); return l; };
    out.silent = await tapped('/#chat=' + CID, (l) => [tab('https://vault.example/', l, { live: false })]);
    out.silent_rooms = await tapped('/#rooms', (l) => [tab('https://vault.example/', l, { live: false })]);
    out.wrong_answer = await tapped('/#chat=' + CID,
                                    (l) => [tab('https://vault.example/', l, { answer: 'something-else' })]);
    out.waits = waits.slice();
    opened.length = 0;
    out.refused = await tapped('/#chat=' + CID,
                               (l) => [tab('https://vault.example/', l, { live: false, loadable: false })]);
    out.refused_opened = opened.slice();
    opened.length = 0;
    out.first_dead = await tapped('/#chat=' + CID, (l) => [tab('https://vault.example/?a', l, { live: false }),
                                                           tab('https://vault.example/?b', l)]);
    out.first_gone = await tapped('/#chat=' + CID,
                                  (l) => [tab('https://vault.example/?a', l, { live: false, loadable: false }),
                                          tab('https://vault.example/?b', l)]);
    out.after_two = opened.slice();
    // The origin's other pages (an upload link with a file on its way, a public link, a note's page, the recording
    // page) never answer, and are passed over: the vault's window behind them is asked.
    opened.length = 0;
    out.upload_first = await tapped('/#chat=' + CID,
                                    (l) => [tab('https://vault.example/u/tok', l, { live: false }),
                                            tab('https://vault.example/?invite=x', l)]);
    out.after_upload_first = opened.slice();
    opened.length = 0;
    out.only_others = await tapped('/#chat=' + CID, (l) => ['/u/tok', '/p/tok', '/l/tok', '/recording',
                                                            '/static/index.html', '/u/']
        .map((p) => tab('https://vault.example' + p, l, { live: false })));
    out.after_only_others = opened.slice();
    openRefused = true;
    out.nothing_left = await tapped('/#chat=' + CID,
                                    (l) => [tab('https://vault.example/?a', l, { live: false, loadable: false })]);
    openRefused = false;

    // What the vault's notices on the screen are, and which of them each push of what was read closes.
    const OTHER = CID.replace('1b4e', '2b4e');
    const chat = (id) => '/#chat=' + id;
    const read = async (data) => {
        const closed = [];
        const on = (name, tag, about) => ({ tag, data: about, close: () => { closed.push(name); } });
        const mine = 'chat-' + CID;
        screen = [on('message', mine, { url: chat(CID), ring: false, at: 1000 }),
                  on('missed call', 'call-' + CID, { url: chat(CID), ring: false, at: 900, missed: true }),
                  on('answered', 'call-' + CID, { url: chat(CID), ring: false, at: 900 }),
                  on('ringing', 'call-' + CID, { url: chat(CID), ring: true, at: 900 }),
                  on('newer', mine, { url: chat(CID), ring: false, at: 1001 }),
                  on('older release', mine, { url: chat(CID), ring: false }),
                  on('other chat', 'chat-' + OTHER, { url: chat(OTHER), ring: false, at: 900 }),
                  on('room', 'room-message', { url: '/#rooms', ring: false, at: 900 }),
                  on('room call', 'room-call', { url: '/#rooms', ring: false, at: 900, missed: true }),
                  on('sign-in ended', 'ended-chat', { url: '/', ring: false, at: 900 }),
                  on('nothing said', undefined, undefined)];
        const before = shown.length;
        await push(Object.assign({ v: 1, kind: 'read' }, data));
        return { closed, shown: shown.length - before };
    };
    out.read = await read({ read: ['chat-' + CID], at: 1000 });
    out.read_rooms = await read({ read: ['room-message'], at: 1000 });
    out.read_no_message = await read({ read: ['call-' + CID, 'room-call', 'ended-chat', chat(CID), '/', 7, null],
                                       at: 1000 });
    out.read_nothing = await read({ at: 1000 });
    out.read_no_time = await read({ read: ['chat-' + CID] });
    out.about = (await push({ v: 1, kind: 'message', title: 'ada', body: 'New message', tag: 'chat-' + CID,
                              url: chat(CID), ring: false, at: 1234, seq: 56 })).options.data;
    out.about_odd = (await push({ v: 1, kind: 'message', title: 'ada', body: 'New message', tag: 'chat-' + CID,
                                  url: chat(CID), ring: false, at: 'now', seq: '56' })).options.data;
    out.missed = {};
    const kinds = ['message', 'ring', 'missed', 'group_started', 'group_missed', 'answered', 'declined'];
    for (const kind of kinds) {
        out.missed[kind] = (await push({ v: 1, kind, title: 'ada', body: 'x',
                                         tag: 'call-' + CID.replace('1b4e', '9b4' + kinds.indexOf(kind)),
                                         url: chat(CID) })).options.data.missed;
    }

    // The ring and the end of one call, in each order; what stands on the screen follows what was shown.
    const call = async (id, steps) => {
        const tag = id.startsWith('ended-') ? id : 'call-' + CID.replace('1b4e', id);
        screen = [];
        const got = [];
        for (const step of steps) {
            if (step === 'swept away') { screen = []; continue; }
            const kind = step === 'called off' ? 'missed' : step;
            const n = await push({ v: 1, kind, title: 'ada', body: kind, tag, url: chat(CID) });
            screen = [{ tag: n.options.tag, title: n.title, body: n.options.body, data: n.options.data,
                        timestamp: Date.now(), close: () => {} }];
            got.push([n.options.body, n.options.renotify, n.options.requireInteraction, n.options.silent,
                      n.options.data.missed]);
        }
        return got;
    };
    out.ring_then_missed = await call('3b4e', ['ring', 'missed']);
    out.ring_swept_then_missed = await call('4b4e', ['ring', 'swept away', 'missed']);
    out.missed_then_ring = await call('5b4e', ['missed', 'ring']);
    out.missed_swept_then_ring = await call('6b4e', ['missed', 'swept away', 'ring']);
    out.declined_then_ring = await call('7b4e', ['declined', 'ring']);
    out.missed_then_ring_signed_out = await call('ended-call-00000000000000aa', ['missed', 'ring']);
    out.two_rings = await call('8b4e', ['ring', 'ring']);
    // What stands there was shown before the browser started this worker anew: only the notice says it.
    screen = [{ tag: 'call-' + CID.replace('1b4e', 'bb4e'), title: 'ada', body: 'before', timestamp: Date.now(),
                data: { url: chat(CID), ring: false, missed: true }, close: () => {} }];
    let n = await push({ v: 1, kind: 'ring', title: 'ada', body: 'ring', tag: screen[0].tag, url: chat(CID) });
    out.after_a_new_start = [n.options.body, n.options.renotify, n.options.silent, n.options.data.missed];
    // It keeps the end of the last fifty calls, nothing of those before.
    screen = [];
    const nth = (i) => 'call-' + CID.replace('1b4e', 'c' + String(i).padStart(3, '0'));
    for (let i = 0; i < 51; i += 1) {
        await push({ v: 1, kind: 'missed', title: 'ada', body: 'missed', tag: nth(i), url: chat(CID) });
    }
    out.kept = [];
    for (const i of [0, 1, 50]) {
        n = await push({ v: 1, kind: 'ring', title: 'ada', body: 'ring', tag: nth(i), url: chat(CID) });
        out.kept.push(n.options.body);
    }
    // A secure room's notices share their tags: a message, or an earlier missed call, says nothing about this call.
    screen = [];
    const room = async (kind, tag) => {
        const n = await push({ v: 1, kind, title: 'Team Vault', body: kind, tag, url: '/#rooms' });
        screen = [{ tag: n.options.tag, title: n.title, body: n.options.body, data: n.options.data,
                    timestamp: Date.now(), close: () => {} }];
        return [n.options.body, n.options.renotify, n.options.silent];
    };
    out.in_a_room = [await room('message', 'room-message'), await room('group_started', 'room-message'),
                     await room('group_missed', 'room-call'), await room('group_started', 'room-call')];
    screen = [];
    const closed = [];
    const old = (name, data, age) => ({ tag: name, data, timestamp: Date.now() - age, close: () => closed.push(name) });
    screen = [old('old ring', { ring: true, two: true }, 61000), old('ring', { ring: true, two: true }, 20000),
              old('group call', { ring: true, two: false }, 61000),
              old('missed', { ring: false, missed: true }, 61000)];
    await push({ v: 1, kind: 'ring', title: 'ada', body: 'x', tag: 'call-' + CID.replace('1b4e', 'ab4e'), url: '/' });
    out.old_rings = closed;

    const answers = [];
    listeners.message({ data: { type: 'dv-notices-close' }, ports: [{ postMessage: (m) => answers.push(m) }] });
    listeners.message({ data: { type: 'dv-notices-close' }, ports: [] });
    out.can_close = answers;
    process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
"""


@pytest.fixture(scope="module")
def seen():
    node = shutil.which("node")
    assert node, "Node is required: the worker's own code must not be skipped"
    done = subprocess.run([node, "-", str(WORKER), CID], input=HARNESS, capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT), env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def _options(n):
    return {k: n["options"][k] for k in ("body", "tag", "data", "renotify", "requireInteraction", "silent")}


def test_a_message_is_shown_as_the_server_sent_it_and_replaces_the_last_quietly(seen):
    assert seen["message"]["title"] == "ada"
    assert _options(seen["message"]) == {"body": "New message", "tag": f"chat-{CID}",
                                         "data": {"url": f"/#chat={CID}", "ring": False, "two": False, "missed": False},
                                         "renotify": False, "requireInteraction": False, "silent": False}
    assert seen["message"]["options"]["icon"] == pf.address("/static/assets/logo-small.png")


def test_a_call_asks_to_be_seen_and_rings_again_under_its_tag(seen):
    assert _options(seen["ring"]) == {"body": "Incoming call", "tag": f"call-{CID}",
                                      "data": {"url": f"/#chat={CID}", "ring": True, "two": True, "missed": False},
                                      "renotify": True, "requireInteraction": True, "silent": False}


@pytest.mark.parametrize("kind, body", [("answered", "Answered on another device"),
                                        ("declined", "Declined on another device")])
def test_a_ring_answered_or_declined_elsewhere_replaces_its_notice_without_a_sound(seen, kind, body):
    assert _options(seen[kind]) == {"body": body, "tag": f"call-{CID}",
                                    "data": {"url": f"/#chat={CID}", "ring": False, "two": False, "missed": False},
                                    "renotify": False, "requireInteraction": False, "silent": True}


def test_a_notice_to_a_device_whose_sign_in_ended_keeps_a_tag_for_each_call_and_one_for_messages(seen):
    """It names no conversation and no call: a call's notices carry ended-call- and 16 hex characters of their own
    (a missed call still replaces its ring, another call's replace neither), every message's one tag (they collapse
    into one). A tag of any other shape is shown under the general one."""
    assert _options(seen["ended_ring"]) == {"body": "Incoming call", "tag": "ended-call-0123456789abcdef",
                                            "data": {"url": "/", "ring": True, "two": True, "missed": False},
                                            "renotify": True, "requireInteraction": True, "silent": False}
    assert seen["ended_tags"] == ["notice"] * 6
    assert _options(seen["ended_message"]) == {"body": "New message", "tag": "ended-chat",
                                               "data": {"url": "/", "ring": False, "two": False, "missed": False},
                                               "renotify": False, "requireInteraction": False, "silent": False}


def test_a_secure_rooms_notice_names_nothing_and_opens_the_front_page(seen):
    assert seen["room"]["title"] == "Team Vault"
    assert _options(seen["room"]) == {"body": "Missed call in a secure room", "tag": "room-call",
                                      "data": {"url": "/", "ring": False, "two": False, "missed": True},
                                      "renotify": True, "requireInteraction": False,
                                      "silent": False}


def test_the_word_that_an_event_begins_soon_is_heard_each_time_and_opens_the_calendar(seen):
    assert seen["soon"]["title"] == "Team Vault"
    assert _options(seen["soon"]) == {"body": "You have an event in 10 minutes", "tag": "calendar-soon",
                                      "data": {"url": "/#calendar", "ring": False, "two": False, "missed": False},
                                      "renotify": True, "requireInteraction": False, "silent": False}
    assert seen["invited"]["title"] == "ada"
    assert _options(seen["invited"]) == {"body": "Invitation to an event", "tag": "calendar-invited",
                                         "data": {"url": "/#calendar", "ring": False, "two": False, "missed": False},
                                         "renotify": True, "requireInteraction": False, "silent": False}
    # It says of no event which it is.
    assert seen["soon_shapes"] == [["notice", "/#calendar"], ["notice", "/#calendar"], ["calendar-soon", "/"]]


RINGS = ["ring", True, True, False, False]
MISSED = ["missed", True, False, False, True]
STILL_MISSED = ["missed", False, False, True, True]


@pytest.mark.parametrize("case", ["ring_then_missed", "ring_swept_then_missed"])
def test_a_missed_call_is_heard_once_more_than_its_ring(seen, case):
    """It takes the place of the ring's notice, with a sound (renotify), and does not stand there until it is pressed
    (requireInteraction)."""
    assert seen[case] == [RINGS, MISSED]


def test_a_ring_that_comes_after_its_end_does_not_ring(seen):
    """The end stands there already, or stood there and was swept away: it is shown again, quietly. Mutations: OVER not
    kept; the notice there not looked for."""
    assert seen["missed_then_ring"] == [MISSED, STILL_MISSED]
    assert seen["missed_then_ring_signed_out"] == [MISSED, STILL_MISSED], "a device whose sign-in has ended"
    assert seen["missed_swept_then_ring"] == [MISSED, STILL_MISSED]
    assert seen["declined_then_ring"] == [["declined", False, False, True, False]] * 2
    assert seen["two_rings"] == [RINGS, RINGS], "a ring of a call that is not over rings"


def test_a_worker_started_anew_reads_the_end_of_a_call_from_its_notice(seen):
    assert seen["after_a_new_start"] == ["before", False, True, True]


def test_the_worker_keeps_the_end_of_the_last_fifty_calls(seen):
    assert seen["kept"] == ["ring", "missed", "missed"]


def test_a_call_in_a_secure_room_sounds_whatever_notice_of_the_room_stands_there(seen):
    """Its notices name no call, so none of them says that this one is over. Mutation: any tag taken for one call's."""
    assert seen["in_a_room"] == [["message", False, False], ["group_started", True, False],
                                 ["group_missed", True, False], ["group_started", True, False]]


def test_a_ring_that_nothing_replaced_goes_with_the_next_one(seen):
    assert seen["old_rings"] == ["old ring"]


@pytest.mark.parametrize("case", ["empty", "not_json", "unknown_kind", "wrong_version", "no_words"])
def test_a_push_it_cannot_read_still_shows_a_notice_in_general_words(seen, case):
    assert seen[case]["title"] == "New notice"
    assert _options(seen[case]) == {"body": "Open the vault to see it.", "tag": "notice",
                                    "data": {"url": "/", "ring": False, "two": False, "missed": False},
                                    "renotify": False, "requireInteraction": False,
                                    "silent": False}


def test_no_control_or_direction_characters_no_long_words_and_only_the_servers_shapes(seen):
    n = seen["hostile"]
    assert n["title"] == "ada" + "x" * 77 and len(n["title"]) == 80
    assert n["options"]["body"] == ("New message" + "y" * 300)[:120]
    assert n["options"]["tag"] == "notice" and n["options"]["data"] == {"url": "/", "ring": False, "two": False,
                                                                                  "missed": False}


def test_a_click_focuses_a_tab_of_the_vault_and_tells_it_which_conversation(seen):
    assert seen["closed"] is True
    assert seen["click_tab"] == [["focus", "https://vault.example/"],
                                 ["message", "https://vault.example/", {"type": "dv-notice-open",
                                                                        "url": f"/#chat={CID}"}]]
    assert seen["click_other_url"] == [["focus", "https://vault.example/#vaults"],
                                       ["message", "https://vault.example/#vaults", {"type": "dv-notice-open",
                                                                                     "url": "/"}]]


def _loaded(address, rest):
    """The address a window is loaded with: the conversation's, with a notice query of its own."""
    assert re.fullmatch(r"/\?notice=[0-9a-z]+-[0-9a-z]+" + re.escape(rest), address), address
    return address


def test_with_no_tab_open_a_click_opens_the_vault_there_and_never_elsewhere(seen):
    first, second = seen["opened"]
    _loaded(first, f"#chat={CID}")
    _loaded(second, "")


def test_a_window_whose_page_does_not_answer_is_loaded_anew_on_the_conversation(seen):
    """A phone that put the page away showed a black window: the tap brought it forward and nothing more happened.
    Mutation: no wait for the answer, no loading anew, an address that differs only after the '#'."""
    focus, message, (verb, url, address) = seen["silent"]
    assert focus == ["focus", "https://vault.example/"]
    assert message == ["message", "https://vault.example/", {"type": "dv-notice-open", "url": f"/#chat={CID}"}]
    assert (verb, url) == ("navigate", "https://vault.example/")
    _loaded(address, f"#chat={CID}")
    _loaded(seen["silent_rooms"][2][2], "#rooms")
    assert seen["silent"][2][2] != seen["silent_rooms"][2][2]
    # The answer is waited for 2.5 seconds, once for each window asked (the harness cuts the wait short).
    assert seen["waits"] and set(seen["waits"]) == {2500}


def test_only_the_pages_own_answer_counts(seen):
    assert [e[0] for e in seen["wrong_answer"]] == ["focus", "message", "navigate"]


def test_a_window_that_answers_is_never_loaded_anew(seen):
    """What is typed in a page that lives stays. Mutation: the answer ignored."""
    assert [e[0] for e in seen["click_tab"]] == ["focus", "message"]
    assert [e[0] for e in seen["click_other_url"]] == ["focus", "message"]


def test_a_window_the_worker_may_not_load_leaves_a_new_window_as_the_last_way(seen):
    assert seen["refused"] == [["focus", "https://vault.example/"],
                               ["message", "https://vault.example/", {"type": "dv-notice-open",
                                                                      "url": f"/#chat={CID}"}]]
    (address,) = seen["refused_opened"]
    _loaded(address, f"#chat={CID}")
    # A browser that refuses the new window by then: nothing more, and no error.
    assert [e[0] for e in seen["nothing_left"]] == ["focus", "message"]


def test_the_origins_other_pages_are_passed_over_and_the_vaults_window_is_asked(seen):
    """An upload link's page first in the browser's order, the vault second: only the vault is brought forward and
    asked. With only such pages open, a new window of the vault is opened and they stay as they are. Mutation: any
    window of the origin taken (the upload's page loaded anew, its file lost)."""
    assert [e[:2] for e in seen["upload_first"]] == [["focus", "https://vault.example/?invite=x"],
                                                     ["message", "https://vault.example/?invite=x"]]
    assert seen["after_upload_first"] == []
    assert seen["only_others"] == []
    (address,) = seen["after_only_others"]
    _loaded(address, f"#chat={CID}")


def test_of_two_windows_only_the_one_asked_and_silent_is_loaded_anew(seen):
    """The first, silent, is loaded anew; the second is never asked nor loaded. Mutation: every window loaded, or the
    second instead."""
    assert [e[:2] for e in seen["first_dead"]] == [["focus", "https://vault.example/?a"],
                                                   ["message", "https://vault.example/?a"],
                                                   ["navigate", "https://vault.example/?a"]]
    # The first may not be loaded (not the worker's, or gone): the second is asked in its turn, and answers.
    assert [e[:2] for e in seen["first_gone"]] == [["focus", "https://vault.example/?a"],
                                                   ["message", "https://vault.example/?a"],
                                                   ["focus", "https://vault.example/?b"],
                                                   ["message", "https://vault.example/?b"]]
    assert seen["after_two"] == []


def test_what_was_read_on_another_device_closes_its_notices_and_shows_nothing(seen):
    """Only messages': a missed call read by a page left open on an empty desk is still news to the person."""
    assert seen["read"] == {"closed": ["message", "older release"], "shown": 0}
    assert seen["read_rooms"] == {"closed": ["room"], "shown": 0}
    assert seen["read_no_message"] == {"closed": [], "shown": 0}
    assert seen["read_nothing"] == {"closed": [], "shown": 0}
    assert seen["read_no_time"] == {"closed": ["older release"], "shown": 0}


def test_a_notice_keeps_which_message_it_is_of_and_whether_a_call_was_missed(seen):
    """So a page that has read up to an earlier message leaves it (static/js/push.js isRead)."""
    assert seen["about"] == {"url": f"/#chat={CID}", "ring": False, "two": False, "at": 1234, "seq": 56,
                             "missed": False}
    assert seen["about_odd"] == {"url": f"/#chat={CID}", "ring": False, "two": False, "missed": False}
    assert seen["missed"] == {"message": False, "ring": False, "missed": True, "group_started": False,
                              "group_missed": True, "answered": False, "declined": False}


def test_the_worker_says_that_it_closes_notices_when_the_page_asks(seen):
    assert seen["can_close"] == [{"closes": True}]


def test_the_notices_live_in_the_one_worker_and_push_js_registers_no_other():
    push_js = (ROOT / "static" / "js" / "push.js").read_text(encoding="utf-8")
    assert push_js.count(".register(") == 1
    assert "navigator.serviceWorker.register('/download-sw.js', { scope: '/' })" in push_js
    for path in (ROOT / "static" / "js").glob("*.js"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if "serviceWorker.register(" in line:
                assert "register('/download-sw.js', { scope: '/' })" in line, (path.name, line)
    worker = WORKER.read_text(encoding="utf-8")
    assert worker.count("addEventListener('push'") == 1 and worker.count("addEventListener('notificationclick'") == 1
