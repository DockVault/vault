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
  * what was read on another device shows nothing: the notices of its messages are closed, and only those (not a call's,
    missed or ringing, not a notice made after the reading, not another conversation's); the worker says that it can
    when the page asks.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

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
            openWindow: async (url) => { opened.push(url); },
        },
    },
    setTimeout, Date, Response: class {}, ReadableStream, URL,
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

const tab = (url, log) => ({
    url,
    focus: async () => { log.push(['focus', url]); },
    postMessage: (m) => { log.push(['message', url, m]); },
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
    await click('https://evil.example/', [tab('https://vault.example/files', log)]);
    out.click_other_url = log;
    await click('/#chat=' + CID, []);
    await click('javascript:alert(1)', []);
    out.opened = opened;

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
    for (const kind of ['message', 'ring', 'missed', 'group_started', 'group_missed', 'answered', 'declined']) {
        out.missed[kind] = (await push({ v: 1, kind, title: 'ada', body: 'x', tag: 'call-' + CID,
                                         url: chat(CID) })).options.data.missed;
    }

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
                                         "data": {"url": f"/#chat={CID}", "ring": False, "missed": False},
                                         "renotify": False, "requireInteraction": False, "silent": False}
    assert seen["message"]["options"]["icon"] == "/static/assets/logo-small.png"


def test_a_call_asks_to_be_seen_and_rings_again_under_its_tag(seen):
    assert _options(seen["ring"]) == {"body": "Incoming call", "tag": f"call-{CID}",
                                      "data": {"url": f"/#chat={CID}", "ring": True, "missed": False},
                                      "renotify": True, "requireInteraction": True, "silent": False}


@pytest.mark.parametrize("kind, body", [("answered", "Answered on another device"),
                                        ("declined", "Declined on another device")])
def test_a_ring_answered_or_declined_elsewhere_replaces_its_notice_without_a_sound(seen, kind, body):
    assert _options(seen[kind]) == {"body": body, "tag": f"call-{CID}",
                                    "data": {"url": f"/#chat={CID}", "ring": False, "missed": False},
                                    "renotify": False, "requireInteraction": False, "silent": True}


def test_a_notice_to_a_device_whose_sign_in_ended_keeps_a_tag_for_each_call_and_one_for_messages(seen):
    """It names no conversation and no call: a call's notices carry ended-call- and 16 hex characters of their own
    (a missed call still replaces its ring, another call's replace neither), every message's one tag (they collapse
    into one). A tag of any other shape is shown under the general one."""
    assert _options(seen["ended_ring"]) == {"body": "Incoming call", "tag": "ended-call-0123456789abcdef",
                                            "data": {"url": "/", "ring": True, "missed": False},
                                            "renotify": True, "requireInteraction": True, "silent": False}
    assert seen["ended_tags"] == ["notice"] * 6
    assert _options(seen["ended_message"]) == {"body": "New message", "tag": "ended-chat",
                                               "data": {"url": "/", "ring": False, "missed": False},
                                               "renotify": False, "requireInteraction": False, "silent": False}


def test_a_secure_rooms_notice_names_nothing_and_opens_the_front_page(seen):
    assert seen["room"]["title"] == "Team Vault"
    assert _options(seen["room"]) == {"body": "Missed call in a secure room", "tag": "room-call",
                                      "data": {"url": "/", "ring": False, "missed": True},
                                      "renotify": False, "requireInteraction": False,
                                      "silent": False}


@pytest.mark.parametrize("case", ["empty", "not_json", "unknown_kind", "wrong_version", "no_words"])
def test_a_push_it_cannot_read_still_shows_a_notice_in_general_words(seen, case):
    assert seen[case]["title"] == "New notice"
    assert _options(seen[case]) == {"body": "Open the vault to see it.", "tag": "notice",
                                    "data": {"url": "/", "ring": False, "missed": False},
                                    "renotify": False, "requireInteraction": False,
                                    "silent": False}


def test_no_control_or_direction_characters_no_long_words_and_only_the_servers_shapes(seen):
    n = seen["hostile"]
    assert n["title"] == "ada" + "x" * 77 and len(n["title"]) == 80
    assert n["options"]["body"] == ("New message" + "y" * 300)[:120]
    assert n["options"]["tag"] == "notice" and n["options"]["data"] == {"url": "/", "ring": False, "missed": False}


def test_a_click_focuses_a_tab_of_the_vault_and_tells_it_which_conversation(seen):
    assert seen["closed"] is True
    assert seen["click_tab"] == [["focus", "https://vault.example/"],
                                 ["message", "https://vault.example/", {"type": "dv-notice-open",
                                                                        "url": f"/#chat={CID}"}]]
    assert seen["click_other_url"] == [["focus", "https://vault.example/files"],
                                       ["message", "https://vault.example/files", {"type": "dv-notice-open",
                                                                                   "url": "/"}]]


def test_with_no_tab_open_a_click_opens_the_vault_there_and_never_elsewhere(seen):
    assert seen["opened"] == [f"/#chat={CID}", "/"]


def test_what_was_read_on_another_device_closes_its_notices_and_shows_nothing(seen):
    """Only messages': a missed call read by a page left open on an empty desk is still news to the person."""
    assert seen["read"] == {"closed": ["message", "older release"], "shown": 0}
    assert seen["read_rooms"] == {"closed": ["room"], "shown": 0}
    assert seen["read_no_message"] == {"closed": [], "shown": 0}
    assert seen["read_nothing"] == {"closed": [], "shown": 0}
    assert seen["read_no_time"] == {"closed": ["older release"], "shown": 0}


def test_a_notice_keeps_which_message_it_is_of_and_whether_a_call_was_missed(seen):
    """So a page that has read up to an earlier message leaves it (static/js/push.js isRead)."""
    assert seen["about"] == {"url": f"/#chat={CID}", "ring": False, "at": 1234, "seq": 56, "missed": False}
    assert seen["about_odd"] == {"url": f"/#chat={CID}", "ring": False, "missed": False}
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
