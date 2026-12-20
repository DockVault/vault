"""The page's side of notices on a device (static/js/push.js): the SHIPPED file run under Node with a browser of fakes
(a service worker registration, its push manager, the page's storage and the vault's API), so:

  * a sign-in that finds the browser subscribed for another account, or for nobody known on this device, turns the
    subscription off before anything else and gives the server nothing (a shared computer never shows the last
    person's notices);
  * the same person's subscription is given again to the server for this sign-in; one made for another key of the
    vault is turned off;
  * a full sign-out of the person who turned notices on turns the browser's subscription off too; another tab's sign-out
    message, or a subscription of someone else, is left alone;
  * turning notices on asks the browser's permission, registers the vault's one worker (/download-sw.js, scope "/"),
    subscribes with the vault's key and visible notices only, and gives the server the address; turning them off
    turns the subscription off and tells the server;
  * a click on a notice opens only a conversation address of the vault's shape.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "static" / "js" / "push.js"
CID = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const SOURCE = fs.readFileSync(process.argv[2], 'utf8');
const CID = process.argv[3];
const b64url = (bytes) => Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const KEY = b64url(Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 7)]));
const OTHER_KEY = b64url(Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 9)]));
// The key of this device's call tags the server gives the page (the bytes 0 to 31), and the tags it makes, by hand:
// "ended-call-" and the first 16 hex characters of HMAC-SHA256 of the call's id under it.
const CALL_TAG_KEY = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8';
const C1_TAG = 'ended-call-6bfa1bc231b634e3';
const C2_TAG = 'ended-call-533abff5db22b5cb';
const tick = () => new Promise((r) => setTimeout(r, 20));

function page({ owner = null, sub = null, user = 'u1', permission = 'granted', hang = false } = {}) {
    const log = [];
    const store = new Map(owner ? [['dockvault.push.owner', owner]] : []);
    const state = { sub: null, registered: false };
    const subscription = (endpoint, key) => ({
        endpoint,
        options: { applicationServerKey: Uint8Array.from(Buffer.from(key.replace(/-/g, '+').replace(/_/g, '/'), 'base64')).buffer },
        toJSON: () => ({ endpoint, keys: { p256dh: 'P256', auth: 'AUTH' } }),
        unsubscribe: async () => {
            log.push(['unsubscribe', endpoint]);
            if (hang) await new Promise(() => {});          // a push service that never answers
            if (state.sub && state.sub.endpoint === endpoint) state.sub = null;
            return true;
        },
    });
    if (sub) { state.sub = subscription(sub.endpoint, sub.key); state.registered = true; }
    const shown = [1, 2].map((n) => ({ close: () => { log.push(['close', n]); } }));
    const calling = [['call-c1', true, 'ring'], ['call-c1', false, 'missed'], ['call-c2', true, 'other ring'],
                     ['chat-c1', false, 'message'], [C1_TAG, true, 'nameless ring'],
                     [C1_TAG, false, 'nameless missed'], [C2_TAG, true, 'other nameless ring'],
                     ['ended-chat', false, 'nameless message']]
        .map(([tag, ring, what]) => ({ tag, data: { url: '/', ring }, close: () => { log.push(['close', what]); } }));
    const reg = {
        getNotifications: async (o) => {
            log.push(['getNotifications']);
            return o && o.tag ? calling.filter((n) => n.tag === o.tag) : shown;
        },
        pushManager: {
            getSubscription: async () => state.sub,
            subscribe: async (o) => {
                log.push(['subscribe', o.userVisibleOnly, b64url(new Uint8Array(o.applicationServerKey))]);
                state.sub = subscription('https://fcm.googleapis.com/fcm/send/new', b64url(new Uint8Array(o.applicationServerKey)));
                return state.sub;
            },
        },
    };
    const answers = {
        '/push/config': { available: true, key: KEY, devices: 1, this_device: true, hide_names: false, here_every: 30,
                          call_tag_key: CALL_TAG_KEY },
        '/push/subscriptions': { devices: 1, this_device: true, hide_names: false, call_tag_key: CALL_TAG_KEY },
        '/push/unsubscribe': { devices: 0, this_device: false, hide_names: false },
        '/push/here': { ok: true },
    };
    const ctx = {
        console, Promise, Date, Math, JSON, Uint8Array, ArrayBuffer, String, Number, Object, Error,
        atob, btoa, setTimeout, clearTimeout, setInterval, clearInterval,
        crypto: { getRandomValues: (a) => { a.fill(1); return a; }, subtle: require('crypto').webcrypto.subtle },
        TextEncoder,
        isSecureContext: true,
        PushManager: function PushManager() {},
        Notification: { permission: 'default', requestPermission: async () => { log.push(['permission']); return permission; } },
        matchMedia: () => ({ matches: false }),
        addEventListener: () => {},
        navigator: {
            userAgent: 'Mozilla/5.0 (X11; Linux x86_64)',
            serviceWorker: {
                register: async (url, o) => { log.push(['register', url, o]); state.registered = true; return reg; },
                getRegistration: async (scope) => { log.push(['getRegistration', scope]); return state.registered ? reg : undefined; },
                ready: Promise.resolve(reg),
                addEventListener: () => {},
            },
        },
        document: {
            readyState: 'complete', visibilityState: 'hidden', hasFocus: () => false,
            getElementById: () => null, querySelector: () => null, addEventListener: () => {},
        },
        localStorage: {
            getItem: (k) => (store.has(k) ? store.get(k) : null),
            setItem: (k, v) => { store.set(k, String(v)); },
            removeItem: (k) => { store.delete(k); },
        },
        currentUser: user ? { id: user } : null,
        apiRequest: async (path, o) => {
            log.push(['api', path, (o && o.method) || 'GET', o && o.body ? JSON.parse(o.body) : null]);
            return JSON.parse(JSON.stringify(answers[path] || {}));
        },
        showToast: () => {},
        navigateToSection: (s) => { log.push(['section', s]); },
        Chat: { want: (id) => { log.push(['want', id]); } },
    };
    ctx.window = ctx;
    vm.createContext(ctx);
    new vm.Script(SOURCE, { filename: 'push.js' }).runInContext(ctx);
    const owned = () => (store.has('dockvault.push.owner') ? store.get('dockvault.push.owner') : null);
    return { Push: ctx.Push, log, owned, state };
}

const calls = (log, kind) => log.filter((e) => e[0] === kind);
const posts = (log) => log.filter((e) => e[0] === 'api' && e[2] !== 'GET').map((e) => [e[1], e[3]]);
const out = {};

(async () => {
    const OLD = 'https://fcm.googleapis.com/fcm/send/old';
    for (const [name, opts] of Object.entries({
        other_owner: { owner: 'someone-else', sub: { endpoint: OLD, key: KEY } },
        no_owner: { owner: null, sub: { endpoint: OLD, key: KEY } },
        same: { owner: 'u1', sub: { endpoint: OLD, key: KEY } },
        new_key: { owner: 'u1', sub: { endpoint: OLD, key: OTHER_KEY } },
        nobody_signed_in: { owner: 'u1', sub: { endpoint: OLD, key: KEY }, user: null },
    })) {
        const p = page(opts);
        await p.Push.start();
        out['start_' + name] = { unsubscribed: calls(p.log, 'unsubscribe').length, posts: posts(p.log), owner: p.owned(),
                                 closed: calls(p.log, 'close').length };
    }

    for (const [name, opts, mode, asked] of [
        ['end_mine', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'end', true],
        ['end_mine_slow', { owner: 'u1', sub: { endpoint: OLD, key: KEY }, hang: true }, 'end', true],
        ['end_not_mine', { owner: 'someone-else', sub: { endpoint: OLD, key: KEY } }, 'end', true],
        ['ran_out', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'end', false],
        ['refused', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'end', undefined],
        ['another_tab', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'tab', false],
        ['another_tab_asked', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'tab', true],
    ]) {
        const p = page(opts);
        let settled = false;
        const answer = p.Push.reset(mode, asked);
        if (answer && typeof answer.then === 'function') answer.then(() => { settled = true; });
        for (let i = 0; i < 5; i += 1) await tick();
        out['reset_' + name] = { unsubscribed: calls(p.log, 'unsubscribe').length, owner: p.owned(),
                                 closed: calls(p.log, 'close').length, settled };
    }

    {
        const q = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY } });
        await q.Push.closeCall('c1');               // before the sign-in gave the page its key
        const before = calls(q.log, 'close').map((e) => e[1]);
        await q.Push.start();
        q.log.length = 0;
        await q.Push.closeCall('c1');
        await q.Push.closeCall('');
        out.close_call = { before, after: calls(q.log, 'close').map((e) => e[1]) };
    }

    let p = page({ owner: null });
    await p.Push.start();
    await p.Push.turnOn();
    out.turn_on = { permission: calls(p.log, 'permission').length, register: calls(p.log, 'register'),
                    subscribe: calls(p.log, 'subscribe'), posts: posts(p.log), owner: p.owned(), key: KEY };

    p = page({ owner: null, permission: 'denied' });
    await p.Push.start();
    try { await p.Push.turnOn(); out.turn_on_denied = { thrown: null }; }
    catch (e) { out.turn_on_denied = { thrown: e.message }; }
    out.turn_on_denied.register = calls(p.log, 'register').length;
    out.turn_on_denied.subscribe = calls(p.log, 'subscribe').length;
    out.turn_on_denied.owner = p.owned();

    p = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY } });
    await p.Push.start();
    p.log.length = 0;
    await p.Push.turnOff();
    out.turn_off = { unsubscribed: calls(p.log, 'unsubscribe').length, posts: posts(p.log), owner: p.owned() };

    p = page({});
    for (const url of ['/#chat=' + CID, '/#chat=../../x', 'https://evil.example/#chat=' + CID, '/']) p.Push.opened(url);
    out.opened = p.log.filter((e) => e[0] === 'want' || e[0] === 'section');

    process.stdout.write(JSON.stringify(out));
    process.exit(0);
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
"""


@pytest.fixture(scope="module")
def seen():
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-", str(PAGE), CID], input=HARNESS, capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT), env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


@pytest.mark.parametrize("case", ["other_owner", "no_owner", "nobody_signed_in"])
def test_a_sign_in_finding_a_subscription_given_for_someone_else_turns_it_off_and_tells_the_server_nothing(seen, case):
    """... and closes the notices the browser shows, the last person's."""
    assert seen[f"start_{case}"] == {"unsubscribed": 1, "posts": [], "owner": None, "closed": 2}


def test_the_same_persons_subscription_is_given_again_for_this_sign_in(seen):
    assert seen["start_same"] == {
        "unsubscribed": 0, "owner": "u1", "closed": 0,
        "posts": [["/push/subscriptions", {"endpoint": "https://fcm.googleapis.com/fcm/send/old",
                                           "keys": {"p256dh": "P256", "auth": "AUTH"}}]]}


def test_a_subscription_made_for_another_key_of_the_vault_is_turned_off(seen):
    assert seen["start_new_key"] == {"unsubscribed": 1, "posts": [], "owner": None, "closed": 0}


def test_a_sign_out_the_person_asked_for_turns_off_their_subscription_and_closes_what_it_shows(seen):
    assert seen["reset_end_mine"] == {"unsubscribed": 1, "owner": None, "closed": 2, "settled": True}
    assert seen["reset_end_not_mine"] == {"unsubscribed": 0, "owner": "someone-else", "closed": 2, "settled": True}


def test_the_notices_shown_are_closed_at_once_even_while_the_push_service_has_not_answered_the_turning_off(seen):
    """The person's own sign-out closes the notices the browser shows on a path of its own: a push service slow to
    answer the turning off (Firefox waits for its reply) never keeps them for the next person, and the promise the
    page waits on settles only once both are done."""
    assert seen["reset_end_mine_slow"] == {"unsubscribed": 1, "owner": None, "closed": 2, "settled": False}


@pytest.mark.parametrize("case", ["ran_out", "refused", "another_tab", "another_tab_asked"])
def test_a_session_that_ran_out_or_was_refused_keeps_the_subscription_for_the_same_persons_next_sign_in(seen, case):
    """A session that ran out (the warning unanswered) or that the server refused signs out without being asked:
    the browser keeps its subscription and its owner, and start() gives it again at that person's next sign-in. A tab
    told that another tab signed out leaves both to that tab."""
    assert seen[f"reset_{case}"] == {"unsubscribed": 0, "owner": "u1", "closed": 0, "settled": True}


def test_the_page_tells_push_whether_the_person_asked_to_sign_out():
    """app.js's logout hands Push.reset whether the sign-out was the person's own choice: a refused request and an
    unanswered session warning call logout() without it."""
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "pushReset = window.Push.reset(mode, how === SIGN_OUT_ASKED)" in app
    # The page is replaced once that is done, or after a short while at most.
    assert "signOutOver = Promise.all([signOutOver, pushDone])" in app
    assert re.search(r"const PUSH_RESET_WAIT_MS = (\d+);", app) and 500 <= int(
        re.search(r"const PUSH_RESET_WAIT_MS = (\d+);", app).group(1)) <= 2000
    watch = (ROOT / "static" / "js" / "session-watch.js").read_text(encoding="utf-8")
    assert re.search(r"logout\(undefined\s*[,)]", watch), "the warning's own end signs out unasked"


# The page's sign-outs nobody asked for: each keeps the device's subscription and lets the server send nameless
# notices until the renewal limit, so each is named here on purpose. (file, the call as written, why.)
UNASKED_SIGN_OUTS = [
    ("app.js", "logout(undefined, (status === 403", "refusal: a request of the session was refused"),
    ("app.js", "logout(refused ? undefined : SIGN_OUT_THIS_TAB)", "refusal: the page's own check at load"),
    ("session-watch.js", "logout(undefined, sentence)", "warning: the session ran out or was refused"),
    ("sso.js", "logout(undefined, 'You unlinked", "unlinking the provider this session came through"),
]
# logout's first argument written out: the person's own choice, this tab alone, or another tab's message.
SIGN_OUT_KINDS = r"(?:SIGN_OUT_ASKED|SIGN_OUT_THIS_TAB|SIGN_OUT_TOLD|'asked'|'this-tab'|'told')"
# Words "logout" that call nothing: app.js names an address's action after it.
NOT_CALLS = [("app.js", "if (a.includes('logout')) return 'logout';")]


def test_every_sign_out_of_the_page_says_whether_the_person_asked_or_is_named_as_unasked():
    """A call of logout() without its kind is a sign-out nobody asked for: the browser keeps its subscription and the
    notices it shows, and the server sends nameless notices until the renewal limit. So every call in static/js
    either says its kind, or is one of the few unasked ones named above; a new unasked caller has to be added there
    on purpose. A call by name (a module that calls window.logout through a helper) counts as well."""
    found_unasked = []
    wrong = []
    for path in sorted((ROOT / "static" / "js").glob("*.js")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("//"):
                continue
            for m in re.finditer(r"(?<![\w$.])logout\(", line):
                if line[:m.start()].rstrip().endswith("function"):
                    continue
                rest = line[m.start():]
                if re.match(r"logout\(\s*" + SIGN_OUT_KINDS + r"\s*[,)]", rest):
                    continue
                named = [u for u in UNASKED_SIGN_OUTS if u[0] == path.name and rest.startswith(u[1])]
                if named:
                    found_unasked.append(named[0])
                else:
                    wrong.append(f"{path.name}:{number}: {line.strip()}")
            for m in re.finditer(r"""['"]logout['"]""", line):
                if any(n[0] == path.name and n[1] in line for n in NOT_CALLS):
                    continue
                if re.search(r"""['"]logout['"]\s*,\s*\[\s*""" + SIGN_OUT_KINDS + r"\s*[,\]]", line[m.start():]):
                    continue
                wrong.append(f"{path.name}:{number}: {line.strip()}")
    assert wrong == [], "a sign-out that says neither its kind nor why it is unasked"
    # Each unasked caller named is still there, once: the list says what the page does.
    assert sorted(found_unasked) == sorted(UNASKED_SIGN_OUTS)


def test_the_client_task_views_sign_out_is_the_persons_own():
    """The Sign out among a running task's ways out is the person's own choice, like the other Sign out buttons."""
    views = (ROOT / "static" / "js" / "client_task_views.js").read_text(encoding="utf-8")
    assert "else if (action === 'sign-out') call('logout', ['asked']);" in views


def test_turning_notices_on_asks_the_browser_registers_the_one_worker_and_subscribes_with_the_vaults_key(seen):
    on = seen["turn_on"]
    assert on["permission"] == 1
    assert on["register"] == [["register", "/download-sw.js", {"scope": "/"}]]
    assert on["subscribe"] == [["subscribe", True, on["key"]]]
    assert on["posts"] == [["/push/subscriptions", {"endpoint": "https://fcm.googleapis.com/fcm/send/new",
                                                    "keys": {"p256dh": "P256", "auth": "AUTH"}}]]
    assert on["owner"] == "u1"


def test_a_browser_that_refuses_its_permission_subscribes_nothing(seen):
    assert seen["turn_on_denied"] == {"thrown": "The browser did not allow notices for this site.", "register": 0,
                                      "subscribe": 0, "owner": None}


def test_turning_notices_off_turns_the_subscription_off_and_tells_the_server(seen):
    assert seen["turn_off"] == {"unsubscribed": 1, "owner": None,
                                "posts": [["/push/unsubscribe", {"endpoint": "https://fcm.googleapis.com/fcm/send/old"}]]}


def test_a_click_on_a_notice_opens_only_a_conversation_of_the_vault(seen):
    assert seen["opened"] == [["want", CID], ["section", "chats"]]


def test_a_page_that_takes_a_call_closes_only_that_calls_ringing_notice(seen):
    """The page answered, declined or joined a call, or learnt it no longer rings: of the notices the browser shows,
    only that call's ringing one closes; its missed call's notice, another call's ring and a message stay. A ring of
    that call shown while the sign-in had ended names no call: its tag is made of this device and the call, under the
    key the server gives the page, and the page makes the same one, so it closes too; another call's nameless ring,
    and a nameless missed call or message, stay. Before the page has its key, only the call's own ring closes."""
    assert seen["close_call"] == {"before": ["ring"], "after": ["ring", "nameless ring"]}
    for name in ("calls.js", "group_calls.js"):
        source = (ROOT / "static" / "js" / name).read_text(encoding="utf-8")
        assert "window.Push.closeCall(id)" in source, name
    calls_js = (ROOT / "static" / "js" / "calls.js").read_text(encoding="utf-8")
    assert re.search(r"function dropIncoming\(id\) \{\s*closeNotice\(id\);", calls_js)
    group_js = (ROOT / "static" / "js" / "group_calls.js").read_text(encoding="utf-8")
    assert re.search(r"function onEnded\(ev\) \{\s*closeNotice\(ev\.call_id\);", group_js)
    assert re.search(r"async function joinCall\([^)]*\) \{\s*closeNotice\(card\.id\);", group_js)
