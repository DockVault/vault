"""One at a time at the notices a browser shows: the vault's worker (static/js/download-sw.js) and its open pages
(static/js/push.js).

Chromium keeps its notices in a list of its own. Asked for them, it strikes off the list what it does not see on the
screen, and a notice it is just putting up is on the list and not on the screen yet. Such a notice then stands there
and belongs to nobody: a click on it opens nothing, and the vault can close it neither once it is read nor at a
sign-out. So nobody may ask while the worker puts one up.

The two SHIPPED files run under Node in one browser of fakes that forgets as Chromium does. The order is forced: a
notice comes on the screen only when the test lets it.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
FILES = [ROOT / "static" / "js" / name for name in ("download-sw.js", "push.js")]

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const [WORKER, PAGE] = [process.argv[2], process.argv[3]].map((f) => fs.readFileSync(f, 'utf8'));
const wait = (ms) => new Promise((r) => { setTimeout(r, ms); });
const settle = () => wait(25);
const id = (n) => `${n}b4e28ba-2fa1-11d2-883f-0016d3cca427`;
const NAMES = { ['chat-' + id(1)]: 'read', ['chat-' + id(2)]: 'other chat', ['call-' + id(3)]: 'missed call',
                ['call-' + id(4)]: 'ring' };

function browser({ locks = true } = {}) {
    const list = new Map();         // what the browser knows of: tag -> {options, made}
    const screen = new Set();       // what the person sees
    let clock = 0, held = null, let_ = null;
    const registration = {
        showNotification: async (title, options) => {
            list.set(options.tag, { options, made: clock += 1 });
            await held;
            screen.add(options.tag);
        },
        getNotifications: async (filter) => {
            const asked = clock += 1, seen = new Set(screen);
            await null;
            for (const [tag, one] of list) if (!seen.has(tag) && one.made < asked) list.delete(tag);
            return [...list].filter(([tag]) => !filter || filter.tag === tag).map(([tag, one]) => ({
                tag, data: one.options.data, timestamp: 0, close: () => { list.delete(tag); screen.delete(tag); },
            }));
        },
    };
    // The browser's own locks: each name has one holder, the others in the order they came; one who waits may give up.
    const queues = {};
    const next = (queue) => {
        const one = queue.waiting.shift();
        queue.taken = !!one;
        if (one) one();
    };
    const turn = { request: (name, { signal } = {}, work) => new Promise((resolve, reject) => {
        const queue = queues[name] = queues[name] || { waiting: [], taken: false };
        const go = async () => {
            try { resolve(await work({ name })); } catch (e) { reject(e); } finally { next(queue); }
        };
        queue.waiting.push(go);
        if (signal) signal.addEventListener('abort', () => {
            const at = queue.waiting.indexOf(go);
            if (at >= 0) { queue.waiting.splice(at, 1); reject(new Error('AbortError')); }
        });
        if (!queue.taken) next(queue);
    }) };
    const navigator = locks ? { locks: turn } : {};

    const heard = {};
    const self = { addEventListener: (type, fn) => { heard[type] = fn; }, skipWaiting: () => {}, navigator,
                   registration, location: { origin: 'https://vault.example' }, clients: { claim: async () => {} } };
    new vm.Script(WORKER).runInNewContext({ self, setTimeout, clearTimeout, AbortController, Date, URL,
                                            Response: class {}, ReadableStream });
    const push = (data) => new Promise((done, fail) => {
        heard.push({ data: { json: () => Object.assign({ v: 1, title: 'ada', body: 'x', url: '/', at: 1 }, data) },
                     waitUntil: (p) => { p.then(done, fail); } });
    });

    const none = () => null;
    const page = {
        console, setTimeout, clearTimeout, setInterval, clearInterval, AbortController, Promise, Date, Math, JSON,
        currentUser: { id: 'u1' }, apiRequest: async () => ({}), isSecureContext: true, addEventListener: () => {},
        navigator: Object.assign({ userAgent: '', serviceWorker: {
            getRegistration: async () => registration, ready: Promise.resolve(registration), addEventListener: () => {},
        } }, navigator),
        document: { readyState: 'complete', visibilityState: 'hidden', hasFocus: () => false,
                    addEventListener: () => {}, getElementById: none, querySelector: none },
        localStorage: { getItem: none, setItem: () => {}, removeItem: () => {} }, AccountMenu: { show: () => {} },
    };
    page.window = page;
    new vm.Script(PAGE).runInNewContext(page);

    const names = (tags) => [...tags].map((tag) => NAMES[tag]).sort();
    return {
        Push: page.Push, push, turn,
        hold: () => { held = new Promise((r) => { let_ = r; }); },
        letGo: () => { held = null; let_(); },
        now: () => ({ known: names(list.keys()), seen: names(screen) }),
    };
}

// A message's notice stands there, and the one of a missed call is being put up: ``meanwhile`` happens, then it is up.
async function during(meanwhile, options) {
    const b = browser(options);
    await b.push({ kind: 'message', tag: 'chat-' + id(1) });
    await b.push({ kind: 'message', tag: 'chat-' + id(2) });
    await b.push({ kind: 'ring', tag: 'call-' + id(4) });
    b.hold();
    const missed = b.push({ kind: 'missed', tag: 'call-' + id(3) });
    await settle();
    const happens = meanwhile(b);
    await wait(400);                    // the page closes what was read a moment after it learns of it
    b.letGo();
    await Promise.all([missed, happens]);
    await settle();
    return b.now();
}

(async () => {
    const out = {};
    const read = (b) => b.push({ kind: 'read', read: ['chat-' + id(1)], at: 5 });
    out.worker = await during(read);
    out.page_read = await during((b) => b.Push.seen('chat:' + id(1)));
    out.page_call = await during((b) => b.Push.closeCall(id(4)));
    out.sign_out = await during((b) => b.Push.reset('end', true));
    out.without_locks = (await during(read, { locks: false })).seen;

    // A page that never gives the turn back, and one that gives it back in time.
    const kept = async (act, ms) => {
        const b = browser();
        await b.push({ kind: 'message', tag: 'chat-' + id(1) });
        let back;
        b.turn.request('dockvault.notices', {}, () => new Promise((r) => { back = r; }));
        const began = Date.now();
        if (ms) setTimeout(() => back(), ms);
        await act(b);
        return Object.assign(b.now(), { after: Date.now() - began });
    };
    const ring = (b) => b.push({ kind: 'ring', tag: 'call-' + id(4) });
    out.kept_ring = await kept(ring);
    out.kept_read = await kept(read);
    out.kept_sign_out = await kept((b) => b.Push.reset('end', true));
    out.given_back = await kept(ring, 200);
    process.stdout.write(JSON.stringify(out));
    process.exit(0);
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
"""


@pytest.fixture(scope="module")
def seen(tmp_path_factory):
    node = shutil.which("node")
    if not node:
        if os.getenv("CI"):
            pytest.fail("Node is required in CI for the notices test")
        pytest.skip("Node is not installed")
    script = tmp_path_factory.mktemp("one") / "one_at_a_time.js"
    script.write_text(HARNESS, encoding="utf-8")
    run = subprocess.run([node, str(script), *map(str, FILES)], capture_output=True, text=True, encoding="utf-8",
                         timeout=60)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


def test_two_pushes_close_together_lose_no_notice(seen):
    """What was read elsewhere arrives while a missed call's notice is being put up."""
    left = ["missed call", "other chat", "ring"]
    assert seen["worker"] == {"known": left, "seen": left}


def test_a_page_that_closes_what_was_read_loses_no_notice(seen):
    left = ["missed call", "other chat", "ring"]
    assert seen["page_read"] == {"known": left, "seen": left}


def test_a_page_that_takes_a_call_loses_no_notice(seen):
    left = ["missed call", "other chat", "read"]
    assert seen["page_call"] == {"known": left, "seen": left}


def test_a_sign_out_leaves_no_notice_that_was_just_being_put_up(seen):
    """Else the next person at the computer sees who called the last one."""
    assert seen["sign_out"] == {"known": [], "seen": []}


def test_a_turn_that_is_not_given_back_holds_up_no_notice(seen):
    for name, known in (("kept_ring", ["read", "ring"]), ("kept_read", []), ("kept_sign_out", [])):
        assert seen[name]["known"] == seen[name]["seen"] == known, name
        assert 900 <= seen[name]["after"] < 3000, name
    assert seen["given_back"]["seen"] == ["read", "ring"] and seen["given_back"]["after"] < 900


def test_a_browser_without_locks_shows_and_closes_as_before(seen):
    assert seen["without_locks"] == ["missed call", "other chat", "ring"]
