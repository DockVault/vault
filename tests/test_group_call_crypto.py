"""The encrypted connections of a group call between browsers (static/js/group_call_crypto.js), run in Node: up to six
tabs with their real lists and keys, over pretended connections and a pretended vault (tests/js/mesh_of_tabs.js).

- Every two people have a secret of their own, which nobody else has; whoever comes later offers.
- Who left takes theirs along; another window gets a new one; nobody who is not on the list is connected to.
- A vault that takes a key away, puts in another one, adds a line or changes a certificate gets no connection, and only
  the person it was done to is shown so.
- When both sides offer at once one offer stands; an offer repeated keeps its secret; a second answer starts over.
- With no answer from the vault for 75 seconds a call of three or more stops, one between two goes on.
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
const { Vault, fast, rest } = require('./tests/js/mesh_of_tabs.js');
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
// What stands with each of the others on one tab, in a word each.
const stands = (tab) => Object.fromEntries(Object.entries(tab.each()).map(([who, one]) => [who,
    one.wrong || (one.connected ? 'connected' : one.late ? 'late' : one.flows ? 'flows' : 'waits')]));
// A vault that changes the setup messages of one kind from one person to another.
const meddle = (from, to, type, change) => {
    vault.change = (tab, ev) => {
        if (tab.who === to && ev.signal && ev.signal.type === type && ev.actor_id === vault.idOf(from)) {
            return change(ev) || ev;
        }
        return ev;
    };
};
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
    return json.loads(r.stdout)


# ---- coming and going

def test_six_people_have_a_secret_for_every_two_of_them():
    got = run("""
const all = await join('ada', 'ben', 'tom', 'kim', 'lea', 'max');
const offers = all.map((t) => vault.log.filter(([who, what]) => who === t.who && what === 'offer').length);
out([vault.complete, offers, all.map((t) => t.made), all.map((t) => new Set(t.mesh.seal.given).size),
     all.map((t) => t.stopped)]);""")
    # Whoever comes later offers to all who were there, so nobody offers twice.
    assert got == [True, [5, 4, 3, 2, 1, 0], [5] * 6, [5] * 6, [None] * 6]


def test_six_people_who_come_at_the_same_moment():
    assert run("""
await Promise.all(['ada', 'ben', 'tom', 'kim', 'lea', 'max'].map((w) => vault.tab(w)));
out([await until(() => vault.complete), vault.places.length]);""") == [True, 6]


def test_everybody_on_the_list_is_shown_and_nobody_else():
    got = run("""
vault.change = (tab, ev) => (ev.signal ? null : ev);        // no setup message arrives
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const three = [stands(ada), stands(tom)];
vault.leaves(ben);
await vault.quiet();
out([three, stands(ada), stands(tom), ada.mesh.nameOf(ben.id), ada.mesh.nameOf(tom.id)]);""")
    assert got == [[{"ben": "waits", "tom": "waits"}, {"ada": "waits", "ben": "waits"}], {"tom": "waits"},
                   {"ada": "waits"}, None, "tom"]


def test_who_left_takes_the_connection_and_its_secret_along():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const [gone, stays] = [ada.to('ben').link, ada.to('tom').link];
const { pc } = ada.to('ben');
const [secret, kept] = [gone.secret, stays.secret];
vault.leaves(ben, { stays: true });          // ben's page goes on listening
await vault.quiet();
ben.mesh.tryAgain(ada.id);                   // and tries to come back in
await vault.quiet();
const pair = await ada.mesh.tab.meet('direct', ben.mesh.tab.publicKey);
out([!!secret, gone.secret, gone.over, pc.signalingState, pair.again(), ada.to('ben'), kept === stays.secret,
     vault.complete, stands(ada), ada.mesh.seal.given.length]);""")
    assert got == [True, None, True, "closed", None, None, True, True, {"tom": "connected"}, 2]


def test_somebody_who_offers_without_being_on_the_list_gets_nothing():
    got = run("""
fast(20);
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
vault.leaves(tom, { stays: true });
await vault.quiet();
const made = ada.made;
// The vault passes on what somebody offers who is not on the list any more.
vault.passes = (ev) => { const to = vault.places.find((p) => p.id === ev.to); if (to) vault.gives(to, ev); };
tom.mesh.tryAgain(ada.id);
await vault.quiet();
const kept = ada.mesh.early.size;
await until(() => !ada.mesh.early.size);
await vault.quiet();
out([kept, ada.mesh.early.size, ada.made - made, stands(ada), ada.stopped, vault.log.some((l) => l[0] === 'read')]);""")
    assert got == [1, 0, 0, {"ben": "connected"}, None, True]


def test_offers_from_many_who_are_not_on_the_list_are_not_all_kept():
    got = run("""
const [ada] = await join('ada');
for (let i = 0; i < 40; i += 1) {
    ada.mesh.signal({ call_event: 'signal', actor_id: `stranger ${i}`, device: 'tab',
        signal: { type: 'offer', gen: 1, key: `key ${i}`, half: 'half', sdp: 'v=0' } });
}
const kept = ada.mesh.early.size;
await vault.quiet();
const [ben] = await join('ben');
out([kept, stands(ada), await until(() => vault.complete, 2000), ada.made]);""")
    # As many as can be on their way at once in a call of six. Somebody on the list is still connected to.
    assert got == [5, {"ben": "connected"}, True, 1]


def test_another_window_of_the_same_person():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const before = [ada.to('ben').link.secret, ada.to('tom').link.secret];
await vault.tab('ben');
await vault.quiet();
const after = [ada.to('ben').link.secret, ada.to('tom').link.secret];
out([vault.complete, before[0] !== after[0], before[1] === after[1], ada.to('ben').device, stands(ada)]);""")
    assert got == [True, True, True, "ben-4", {"ben": "connected", "tom": "connected"}]


def test_an_offer_that_comes_before_the_word_that_somebody_joined():
    got = run("""
const [ada] = await join('ada');
let held = null;
vault.change = (tab, ev) => {
    if (tab === ada && ev.call_event === 'change') { held = ev; return null; }
    return ev;
};
await join('ben');
const { made } = ada;
vault.says(ada, held);                         // the change comes after all: it is an old one by now
await vault.quiet();
out([!!held, vault.complete, made, ada.made, vault.log.filter((l) => l[0] === 'read').length]);""")
    assert got == [True, True, 1, 1, 1]


def test_on_the_way_back_from_a_media_server_an_offer_waits_until_that_has_ended():
    """Ben's page was quicker. Mutation: taken at once, Ada's page sends to him while the way through the media server
    is still there, and then ends the connection it has just answered."""
    got = run("""
const [ada, ben] = await join('ada', 'ben');
let ends;
const room = (closes) => ({ close: () => closes, listed: async () => {}, sends() {}, out: new Map(), of: () => null,
    has: () => false, secret: { standing() {} }, state: 'on', paused: false, holds: 1 });
[[ada, new Promise((go) => { ends = go; })], [ben, Promise.resolve()]].forEach(([tab, closes]) => {
    tab.mesh.room = room(closes);
    tab.mesh.arrived(tab.mesh.room);
});
const none = [ada, ben].map((tab) => tab.mesh.each.some((one) => one.peer && one.peer.link.flows));
const [made, his] = [ada.made, ben.made];
vault.tells({ joined: [], left: [] });                          // the call goes between the browsers again
await rest(300);
const meanwhile = [ada.made - made, ben.made - his];
ends();
const back = await until(() => vault.complete);
await rest(300);
out([none, meanwhile, back, ada.made - made, ben.made - his, vault.complete]);""")
    assert got == [[False, False], [0, 1], True, 1, 1, True]


def test_an_offer_waits_also_for_the_keys_of_somebody_met_through_the_media_server_only():
    """Ada knows Ben's key, and has no keys with him yet. Mutation: his offer is dropped, and both wait for twenty
    seconds."""
    got = run("""
const [ada, ben] = await join('ada', 'ben');
[ada, ben].forEach((tab) => {
    tab.mesh.room = { close: async () => {}, listed: async () => {}, sends() {}, out: new Map(), of: () => null,
        has: () => false, secret: { standing() {} }, state: 'on', paused: false, holds: 1 };
    tab.mesh.arrived(tab.mesh.room);
});
const him = ada.mesh.with(ben.id);
const { pair } = him;
him.pair = null;
ada.mesh.tab.meet = async () => { await rest(300); return pair; };
vault.tells({ joined: [], left: [] });
const from = performance.now();
await rest(100);
const back = await until(() => vault.complete);
out([back, performance.now() - from]);""")
    assert got[0] is True and got[1] < 5000


def test_no_direct_connection_is_made_once_the_call_goes_through_a_media_server():
    """Ada came back, Ben's page waits a moment before it connects to her again, and the call moves meanwhile. Mutation:
    made all the same, nobody ends it: he does not hear her, and "Paused" and "Connection lost" are never said."""
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const page = ben.mesh.page;
page.rests = () => 100;
const made = ben.made;
ada.mesh.offers(ada.mesh.with(ben.id));                         // a new connection of hers
await rest(50);
ben.mesh.room = { state: 'on', out: new Map(), of: () => null, has: () => false, paused: true, holds: 1, close() {},
    secret: { without: 0 } };
ben.mesh.arrived(ben.mesh.room);
await rest(200);
out([ben.made - made, ben.mesh.way, ben.mesh.whole]);""")
    assert got == [0, "on", {"is": "paused", "again": False}]


def test_a_change_that_never_came_is_noticed_by_the_vaults_number():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
vault.change = (tab, ev) => (tab === ada && ev.call_event === 'change' ? null : ev);
vault.leaves(ben);
await vault.quiet();
const before = stands(ada);
ada.mesh.word(vault.info());
await vault.quiet();
out([before, stands(ada), ada.to('ben')]);""")
    assert got == [{"ben": "connected", "tom": "connected"}, {"tom": "connected"}, None]


def test_the_word_that_a_tab_left_ends_its_connection_and_the_list_decides():
    """The word alone keeps nobody out for good: they are still on the list, so they are shown, and can come back."""
    got = run("""
fast(10);
const [ada, ben] = await join('ada', 'ben');
ada.mesh.left(ben.id, 'another-window');
const other = stands(ada);
ada.mesh.left(ben.id, ben.device);
const after = [stands(ada), ada.to('ben')];
const reads = () => vault.log.filter((l) => l[0] === 'read' && l[1] === 'ada').length;
const before = reads();
const read = await until(() => reads() > before, 3000);
await vault.quiet();
ada.mesh.tryAgain(ben.id);
out([other, after, read, stands(ada), await until(() => vault.complete)]);""")
    assert got == [{"ben": "connected"}, [{"ben": "waits"}, None], True, {"ben": "waits"}, True]


def test_the_check_is_about_who_is_in_the_call_now():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const about = async () => {
    await ada.mesh.settled();
    return ada.mesh.tab.checks.state().people.map((one) => one.person).sort().join();
};
const three = await about() === [ben.id, tom.id].sort().join();
vault.leaves(tom);
await vault.quiet();
out([three, await about() === ben.id]);""")
    assert got == [True, True]


@pytest.mark.parametrize("wrong", ["ada", "ben"])
def test_a_browser_that_names_another_certificate_than_the_keys_are_bound_to_sends_nothing_out(wrong):
    """ben joins, so he offers and ada answers: in either's text the certificate has to be the connection's own."""
    got = run(f"""
const [ada] = await join('ada');
const other = `sha-256 ${{Array(32).fill('AB').join(':')}}`;
const seen = [];
vault.change = (tab, ev) => {{
    if (ev.signal && ev.signal.sdp) seen.push(ev.signal.sdp.includes(other));
    return ev;
}};
if ('{wrong}' === 'ada') ada.says = other;
await vault.tab('ben', '{wrong}' === 'ben' ? {{ says: other }} : {{}});
await vault.quiet();
out([seen.length > 0, seen.some(Boolean), vault.complete]);""")
    assert got == [wrong == "ada", False, False]


def test_somebody_new_who_offers_nothing_is_said_to_be_out_of_reach():
    got = run("""
fast(100);
const [ada] = await join('ada');
vault.change = (tab, ev) => (ev.signal ? null : ev);
const [ben] = await join('ben');
const late = await until(() => ada.each().ben.late);
vault.change = (tab, ev) => ev;
ada.mesh.tryAgain(ben.id);
out([late, await until(() => stands(ada).ben === 'connected')]);""")
    assert got == [True, True]


# ---- what goes out and comes in

def test_what_a_page_sends_goes_through_the_link_of_each_person():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const wants = () => ['ben', 'tom'].map((w) => ada.to(w).link.wants);
const before = JSON.stringify(wants());
Object.assign(ada, { sound: null, picture: 'a screen', shows: 'screen' });
ada.mesh.sends();
out([JSON.parse(before), wants()]);""")
    one, two = {"audio": "ada's voice as microphone", "video": None}, {"audio": None, "video": "a screen as screen"}
    assert got == [[one, one], [two, two]]


def test_a_picture_has_its_limits_before_its_first_frame_with_whoever_offered_and_whoever_answered():
    """The lines of whoever answers are made by the browser out of the offer, without the limits the page gives its own."""
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const first = (tab, to) => tab.limited.filter(([who]) => who === to.id).map(([, flows]) => flows);
out([await until(() => stands(ada).ben === 'connected'), first(ada, ben), first(ben, ada)]);""")
    assert got[0] is True
    for flowed in got[1:]:
        assert flowed and flowed[0] is False, got


def test_a_track_is_played_once_a_frame_of_it_opened():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const { link, stream, shows } = ada.to('ben');
const before = stream.getTracks().length;
ada.mesh.seal.on.opened(link, 'video', 'screen');
const after = stream.getTracks().map((t) => t.kind);
ada.mesh.seal.on.opened(link, 'video', 'camera');
// A line of a connection that is no more brings nothing.
vault.leaves(ben);
await vault.quiet();
ada.mesh.seal.on.opened(link, 'audio', 'microphone');
out([before, after, stream.getTracks().length, shows]);""")
    assert got == [0, ["video"], 1, {"video": "camera"}]


def test_candidates_wait_for_the_connection_they_belong_to():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const [one, two] = [ada.to('ben'), ben.to('ada')];
const right = one.pc.candidates.join() === two.pc.fingerprint && two.pc.candidates.join() === one.pc.fingerprint;
const from = (gen, name) => ({ call_event: 'signal', actor_id: ben.id, device: ben.device,
    signal: { type: 'candidates', gen, candidates: [{ candidate: name }] } });
await ada.mesh.signal(from(one.theirs - 1, 'of an old one'));
await ada.mesh.signal(from(one.theirs + 1, 'of one to come'));
await ada.mesh.signal(from(one.theirs, 'of this one'));
out([right, one.pc.candidates.slice(1)]);""")
    assert got == [True, ["of this one"]]


def test_candidates_that_come_before_their_connection_are_kept_and_older_ones_do_not_push_them_out():
    got = run("""
const [ada] = await join('ada');
const held = [];
vault.change = (tab, ev) => {
    if (tab === ada && ev.signal && ev.signal.type === 'offer') { held.push(ev); return null; }
    return ev;
};
const [ben] = await join('ben');
const { theirs } = ada.to('ben') || { theirs: 0 };
vault.change = (tab, ev) => ev;
await ada.mesh.signal(held[0]);
await vault.quiet();
const one = ada.to('ben');
const early = one.pc.candidates.slice();
// Another connection of ben's: his new one's candidates come first, among many of the one before.
const from = (gen, name) => ({ call_event: 'signal', actor_id: ben.id, device: ben.device,
    signal: { type: 'candidates', gen, candidates: [{ candidate: name }] } });
for (let i = 0; i < 300; i += 1) await ada.mesh.signal(from(one.theirs - 1, 'old'));
vault.change = (tab, ev) => {
    if (tab === ada && ev.signal && ev.signal.type === 'offer') { held.push(ev); return null; }
    return ev;
};
ben.mesh.tryAgain(ada.id);
await vault.quiet();
vault.change = (tab, ev) => ev;
await ada.mesh.signal(held[1]);
await vault.quiet();
const two = ada.to('ben');
out([theirs, early.length, early[0] === ben.log[0], two !== one, two.pc.candidates, ben.log[1], vault.complete]);""")
    assert got == [0, 1, True, True, [got[5]], got[5], True]


# ---- offers

@pytest.mark.parametrize("first, second", [("ada", "ben"), ("ben", "ada")])
def test_when_both_offer_at_once_the_larger_id_stands(first, second):
    got = run(f"""
vault.idOf('{first}');                          // the ids are in this order, whoever comes first
const [ada, ben] = await join('ada', 'ben');
const before = ada.to('ben').link.secret;
ada.mesh.tryAgain(ben.id);
ben.mesh.tryAgain(ada.id);
const done = await until(() => vault.complete && ada.to('ben').link.secret !== before);
await vault.quiet();
out([done, vault.complete, ada.to('ben').offerer, ben.to('ada').offerer, ada.made, ben.made,
     ada.again + ben.again]);""")
    larger = second == "ada"
    # The one whose offer stood made one connection for it, the other one its own and one to answer with.
    # Nobody offers a third time: the smaller id's offer was on its way at the same moment, no more.
    assert got == [True, True, larger, not larger, 2 if larger else 3, 3 if larger else 2, 0]


def test_an_offer_that_never_came_is_made_again_when_the_other_side_offers():
    """The larger id's offer was lost. The other one's does not stand against it, and is no crossing any more. It is the
    same offer: nobody answered it."""
    got = run("""
fast(20);
const [ada] = await join('ada');
const offers = [];
let lost = true;
vault.change = (tab, ev) => {
    if (tab !== ada || !ev.signal) return ev;
    if (ev.signal.type === 'offer') offers.push(JSON.stringify(ev.signal));
    return lost ? null : ev;
};
const [ben] = await join('ben');
lost = false;
await rest(150);
ada.mesh.tryAgain(ben.id);
out([await until(() => vault.complete), ben.again, ben.made, ben.to('ada').offerer, offers.length,
     offers[0] === offers[1]]);""")
    assert got == [True, 1, 1, True, 2, True]


def test_an_offer_given_up_does_not_stand_against_a_new_one():
    got = run("""
const [ada] = await join('ada');
vault.change = (tab, ev) => (tab === ada && ev.signal ? null : ev);
const [ben] = await join('ben');
vault.change = (tab, ev) => ev;
ben.to('ada').unreachable = true;              // the page tried often enough
ada.mesh.tryAgain(ben.id);
out([await until(() => vault.complete), ben.again, ben.made, ben.to('ada').offerer]);""")
    assert got == [True, 0, 2, False]


def test_the_side_that_answered_asks_for_new_addresses():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const before = ada.to('ben').link.secret;
ada.sends(ada.to('ben'), { type: 'restart' });
ben.sends(ben.to('ada'), { type: 'restart' });         // the side that offers is asked, not the other
await vault.quiet();
out([ada.again, ben.again, ben.to('ada').pc.restarts, vault.complete, ada.to('ben').link.secret === before]);""")
    assert got == [0, 1, 1, True, True]


def test_an_offer_on_another_network_keeps_the_secret():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const [one, two] = [ada.to('ben'), ben.to('ada')];
const before = one.link.secret;
two.tries = 1;
await ben.mesh.offersAgain(two, 1);
await vault.quiet();
const tried = two.tried;
await ben.mesh.offersAgain(two, 7);            // not the page's last try any more
await vault.quiet();
out([two.pc.restarts, tried, vault.complete, one.link.secret === before, one.link.secrets, two.link.secrets, ada.made,
     ada.to('ben') === one, vault.log.filter((l) => l[1] === 'answer').length]);""")
    assert got == [1, 1, True, True, 1, 1, 1, True, 2]


def test_an_offer_on_another_network_names_the_addresses_there_and_later_ones_go_after_it():
    """One named after the offer only can come after the first packet from it, and the other browser may then leave the
    new way alone for seconds. So the offer waits for the search, and for no longer than a moment."""
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const two = ben.to('ada');
const went = [];
vault.change = (tab, ev) => { if (tab === ada && ev.signal) went.push(ev.signal); return ev; };
const tries = [];
for (const [ms, ends] of [[20, 40], [20, 1500]]) {
    went.length = 0;
    two.pc.looks = () => {
        setTimeout(() => two.pc.finds(`at ${ms}`), ms);
        setTimeout(() => two.pc.finds(null), ends);
    };
    two.tries += 1;
    const at = performance.now();
    const over = ben.mesh.offersAgain(two, two.tries);
    await rest(30);
    const early = [went.length, two.waits];
    await over;
    const took = performance.now() - at;
    await vault.quiet();
    tries.push([early, went.map((s) => s.type), went[0].sdp.includes(`a=candidate:at ${ms}`), two.waits, took]);
}
out([tries, vault.complete]);""")
    for early, went, named, waits, took in got[0]:
        assert early == [0, True] and went == ["offer", "candidates"] and named and not waits, got
        assert took < 1000, got
    assert got[1] is True


def test_the_addresses_of_another_network_rank_above_the_old_ones_in_an_offer_and_in_its_answer():
    """As both browsers do, each search has a name of its own, and Firefox gives a new network a lower rank."""
    got = run("""
const ranks = [];
let search = 0;
const look = (one) => {
    const { createOffer, createAnswer } = one.pc;
    const named = (make) => async (...how) => {
        const text = await make.apply(one.pc, how);
        search += 1;
        const rank = 2122252543 - (search - 1) * 65536;
        const lines = [`a=ice-ufrag:s${search}`, `a=candidate:1 1 udp ${rank} 192.0.2.1 9 typ host`, ''];
        return { ...text, sdp: text.sdp + lines.join('\\r\\n') };
    };
    Object.assign(one.pc, { createOffer: named(createOffer), createAnswer: named(createAnswer) });
};
const [ada, ben] = await join('ada', 'ben');
const [two, one] = [ben.to('ada'), ada.to('ben')];
[one, two].forEach(look);
vault.change = (tab, ev) => {
    if (ev.signal && ev.signal.sdp) ranks.push([ev.signal.type, Number(/ udp (\\d+) /.exec(ev.signal.sdp)[1])]);
    return ev;
};
for (let k = 0; k < 3; k += 1) {
    two.tries += 1;
    await ben.mesh.offersAgain(two, two.tries);
    await vault.quiet();
}
out([ranks, vault.complete]);""")
    offers, answers = ([rank for kind, rank in got[0] if kind == one] for one in ("offer", "answer"))
    assert len(offers) == len(answers) == 3 and got[1] is True, got
    assert offers == sorted(set(offers)) and answers == sorted(set(answers)), got


def test_what_the_other_side_says_of_its_addresses_reaches_the_browser_raised():
    """In an offer, in its answer and one by one, once the way in use goes to an address nobody named."""
    got = run("""
const heard = [];
const rank = (text) => Number(/ udp (\\d+) /.exec(text)[1]) >= 111 * 2 ** 24;
const [ada, ben] = await join('ada', 'ben');
const [two, one] = [ben.to('ada'), ada.to('ben')];
let search = 0;
const line = (name) => `candidate:1 1 udp 2122252543 192.0.2.1 9 typ host ufrag ${name}`;
for (const { pc } of [one, two]) {
    const { createOffer, createAnswer, setRemoteDescription } = pc;
    const with1 = (make) => async (...how) => {
        const text = await make.apply(pc, how);
        search += 1;
        return { ...text, sdp: `${text.sdp}a=ice-ufrag:s${search}\\r\\na=${line(`s${search}`)}\\r\\n` };
    };
    Object.assign(pc, { createOffer: with1(createOffer), createAnswer: with1(createAnswer),
        setRemoteDescription: async (d) => {
            heard.push([d.type, rank(d.sdp)]);
            await setRemoteDescription.call(pc, d);
        },
        addIceCandidate: async (c) => { heard.push(['one', rank(c.candidate)]); } });
    window.CallConnection.flow().note(new Map([
        ['P', { id: 'P', type: 'candidate-pair', selected: true, remoteCandidateId: 'R' }],
        ['R', { id: 'R', type: 'remote-candidate', candidateType: 'prflx' }]]), 0, pc);
}
two.tries += 1;
await ben.mesh.offersAgain(two, two.tries);
await vault.quiet();
const low = window.CallConnection.ranked({}, line('s1'), 's1');
await ada.mesh.candidates(ada.mesh.with(ben.id), { type: 'candidate', gen: one.theirs,
    candidate: { candidate: low, usernameFragment: 's1' } });
out([heard, vault.complete]);""")
    assert got == [[["offer", True], ["answer", True], ["one", True]], True], got


def test_an_answer_to_an_offer_replaced_since_is_left():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const two = ben.to('ada');
const held = [];
vault.change = (tab, ev) => {
    if (tab === ben && ev.signal && ev.signal.type === 'answer') { held.push(ev); return null; }
    return ev;
};
two.tries = 1;
await ben.mesh.offersAgain(two, 1);
await vault.quiet();
two.pc.signalingState = 'stable';              // the browser lets a new offer take the place of the first
two.tries = 2;
await ben.mesh.offersAgain(two, 2);
await vault.quiet();
await ben.mesh.signal(held[0]);
const after = two.pc.signalingState;
await ben.mesh.signal(held[1]);
out([held.length, after, two.pc.signalingState, vault.complete]);""")
    assert got == [2, "have-local-offer", "stable", True]


def test_a_late_answer_to_an_offer_of_before_is_nobodys_doing():
    """One for each offer replaced: said is only what does not open beyond that."""
    got = run("""
fast(20);
const [ada] = await join('ada');
const held = [];
vault.change = (tab, ev) => {
    if (tab.who === 'ben' && ev.signal && ev.signal.type === 'answer') { held.push(ev); return null; }
    return ev;
};
const [ben] = await join('ben');
ben.mesh.tryAgain(ada.id);
await until(() => held.length === 2);
await vault.quiet();
const made = ben.made;
await ben.mesh.signal(held[0]);
await rest(400);                                    // eight seconds
const waits = [stands(ben), ben.made - made];
await ben.mesh.signal(held[0]);
await rest(400);
const twice = stands(ben);
ben.mesh.tryAgain(ada.id);
await until(() => held.length === 3);
await ben.mesh.signal(held[1]);
await ben.mesh.signal(held[2]);
out([waits, twice, await until(() => vault.complete)]);""")
    assert got == [[{"ada": "waits"}, 0], {"ada": "changed"}, True]


@pytest.mark.parametrize("times", [1, 2])
@pytest.mark.parametrize("how", ["new addresses", "as it is"])
def test_an_answer_said_twice_that_comes_after_a_new_offer_is_nobodys_doing(times, how):
    """The offer was made again, or said again as it is, for no answer came at first, and so it was answered twice.
    The second answer comes when this side has offered a new connection, and the answer to that one takes long. One more
    than there were offers is somebody's doing."""
    again = "saysAgain(ada.to('ben'))" if how == "as it is" else "offersAgain(ada.to('ben'), ada.to('ben').tries += 1)"
    got = run(f"""
fast(20);
const [ada, ben] = await join('ada', 'ben');
let holds = true;
const kept = [];
vault.change = (tab, ev) => {{
    const answer = tab.who === 'ada' && ev.signal && ev.signal.type === 'answer';
    if (!answer || !holds || ev.let) return ev;
    kept.push(ev);
    return null;
}};
const comes = (ev) => vault.gives(ada, {{ ...ev, let: true }});
const {{ made }} = ada;
ada.mesh.tryAgain(ben.id);
await until(() => ada.made > made && kept.length === 1);
ada.mesh.{again};
await until(() => kept.length === 2);
const [first, second] = kept;
comes(first);
await until(() => ada.to('ben').theirs);
ada.mesh.tryAgain(ben.id);
await until(() => kept.length === 3);
for (let n = 0; n < {times}; n += 1) comes(second);
await rest(400);                                            // eight seconds
const then = stands(ada).ben;
holds = false;
out([then, {times} > 1 || await until(() => vault.complete)]);""")
    assert got == ["waits" if times == 1 else "changed", True], got


def test_a_new_try_has_its_own_time_for_something_right_to_come():
    got = run("""
fast(20);
const [ada] = await join('ada');
const held = [];
let holds = true;
vault.change = (tab, ev) => {
    if (holds && tab.who === 'ben' && ev.signal && ev.signal.type === 'answer') { held.push(ev); return null; }
    return ev;
};
const [ben] = await join('ben');
await until(() => held.length === 1);
const other = structuredClone(held[0]);
other.signal.half = `${other.signal.half.slice(0, 40)}AAAA${other.signal.half.slice(44)}`;
await ben.mesh.signal(other);                       // what was changed on the way
await rest(175);                                    // three and a half seconds
ben.mesh.tryAgain(ada.id);
await until(() => held.length === 2);
await rest(100);                                    // more than five since then, two since the new try
const waits = stands(ben);
await ben.mesh.signal(held[1]);
const done = await until(() => vault.complete, 1000);
await rest(400);
out([waits, done, stands(ben)]);""")
    assert got == [{"ada": "waits"}, True, {"ada": "connected"}]


def test_a_side_that_lost_its_connection_answers_anew_and_the_other_starts_over():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const before = ada.to('ben').link.secret;
ada.mesh.left(ben.id, ben.device);             // ada's side is gone; ben does not know it
const two = ben.to('ada');
two.tries = 1;
await ben.mesh.offersAgain(two, 1);            // the same number and half as before
const done = await until(() => vault.complete);
await vault.quiet();
const given = ada.mesh.seal.given;
out([done, given.length, new Set(given).size, given[0] === before, ben.made]);""")
    # Three secrets at ada's: the first, one for the offer said again, and that of the connection ben then made.
    assert got == [True, 3, 3, True, 2]


def test_every_text_goes_with_the_ranks_for_the_other_side_from_the_first_on():
    """The first offer, the same one said again, and the answer. A first offer with the browser's own ranks would stand
    above all that is said of later networks."""
    got = run("""
const { Connection } = require('./tests/js/mesh_of_tabs.js');
Connection.prototype.looks = function () {
    this.finds('1 1 udp 2122252543 192.0.2.1 9 typ host');
    this.finds(null);
};
const said = [];
vault.change = (tab, ev) => {
    if (!ev.signal || !ev.signal.sdp) return ev;
    const [, rank] = / udp (\\d+) /.exec(ev.signal.sdp);
    said.push([ev.signal.type, rank < 110 * 2 ** 24]);
    return ev.signal.type === 'answer' ? null : ev;
};
const [, ben] = await join('ada', 'ben');
await ben.mesh.saysAgain(ben.to('ada'));
await vault.quiet();
out(said);""")
    assert got == [["offer", True], ["answer", True]] * 2, got


def test_an_offer_said_again_is_the_same_one_and_two_answers_to_it_make_one_connection():
    got = run("""
const [ada] = await join('ada');
const held = [];
const offers = [];
vault.change = (tab, ev) => {
    if (ev.signal && ev.signal.type === 'offer') offers.push(ev.signal);
    if (ev.let || tab.who !== 'ben' || !ev.signal || ev.signal.type !== 'answer') return ev;
    held.push(ev);
    return null;
};
const [ben] = await join('ben');
const two = ben.to('ada');
await ben.mesh.saysAgain(two);
await vault.quiet();
const same = JSON.stringify(offers[0]) === JSON.stringify(offers[1]);
const { half, gen } = held[0].signal;
const answers = [held.length, held[1].signal.half === half, held[1].signal.gen === gen];
held.forEach((ev) => vault.gives(ben, { ...ev, let: true }));
const done = await until(() => vault.complete);
await vault.quiet();
await ben.mesh.saysAgain(two);                 // answered: it is said no more
await vault.quiet();
out([same, answers, done, vault.complete, ada.made, ben.made, two.link.secrets, two.pc.restarts, offers.length,
     stands(ben)]);""")
    assert got == [True, [2, True, True], True, True, 1, 1, 1, 0, 2, {"ada": "connected"}]


@pytest.mark.parametrize("first", [0, 1])
def test_two_answers_with_another_half_each_end_in_one_secret_whichever_comes_first(first):
    """Their side of the connection was gone when the offer was said again, so they answered it with a new half. With the
    first answer taken the two sides have no secret in common, and this one begins anew; with the second one taken the
    other is an old one."""
    got = run(f"""
const [ada] = await join('ada');
const held = [];
let holds = true;
vault.change = (tab, ev) => {{
    if (!holds || ev.let || tab.who !== 'ben' || !ev.signal || ev.signal.type !== 'answer') return ev;
    held.push(ev);
    return null;
}};
const [ben] = await join('ben');
await until(() => held.length === 1);
ada.mesh.left(ben.id, ben.device);
await ben.mesh.saysAgain(ben.to('ada'));
await until(() => held.length === 2);
const other = held[0].signal.half !== held[1].signal.half;
holds = false;
for (const n of [{first}, {1 - first}]) {{ vault.gives(ben, {{ ...held[n], let: true }}); await vault.quiet(); }}
const done = await until(() => vault.complete);
await vault.quiet();
out([other, done, vault.complete, ben.made, stands(ben), ben.stopped]);""")
    assert got == [True, True, True, 2 if first == 0 else 1, {"ada": "connected"}, None], got


def test_an_old_offer_and_an_old_answer_do_nothing():
    got = run("""
const heard = [];
vault.change = (tab, ev) => { if (ev.signal && ev.signal.half) heard.push([tab, ev]); return ev; };
const [ada, ben] = await join('ada', 'ben');
await ben.mesh.tryAgain(ada.id);
await vault.quiet();
const before = [ada.to('ben'), ben.to('ada'), ada.to('ben').link.secret];
const messages = heard.slice();
for (const [tab, ev] of messages) await tab.mesh.signal(structuredClone(ev));
await vault.quiet();
out([messages.length, before[0] === ada.to('ben'), before[1] === ben.to('ada'), before[2] === ada.to('ben').link.secret,
     vault.complete, ada.made]);""")
    assert got == [4, True, True, True, True, 2]


def test_a_connection_that_did_not_come_to_be_gets_a_new_half():
    got = run("""
const [ada] = await join('ada');
let broken = 0;
const { page } = ada.mesh;
const { open } = page;
page.open = (peer) => { broken += 1; if (broken === 1) throw new Error('the browser would not'); return open(peer); };
const offers = [];
vault.change = (tab, ev) => { if (tab === ada && ev.signal && ev.signal.type === 'offer') offers.push(ev); return ev; };
const [ben] = await join('ben');
const first = ada.each().ben.flows;
await ada.mesh.signal(structuredClone(offers[0]));
out([broken, first, await until(() => vault.complete), ada.stopped]);""")
    assert got == [2, False, True, None]


# ---- a vault that changes what it passes on

def test_a_key_taken_off_the_list():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
vault.change = (tab, ev) => {
    if (ev.whole && tab.who === 'tom') delete ev.whole.keys[ada.mesh.tab.name];
    return ev;
};
const [tom] = await join('tom');
out([stands(tom), tom.to('ada'), tom.stopped, tom.mesh.seal.given.length]);""")
    assert got == [{"ada": "no-keys", "ben": "connected"}, None, None, 1]


# An answer has no key in it.
@pytest.mark.parametrize("what, kind, to", [
    ("key", "offer", "ada"), ("half", "offer", "ada"), ("gen", "offer", "ada"), ("half", "answer", "tom"),
    ("gen", "answer", "tom")])
def test_keys_taken_out_of_a_message(what, kind, to):
    got = run(f"""
fast(10);
meddle('{"tom" if to == "ada" else "ada"}', '{to}', '{kind}', (ev) => {{ delete ev.signal.{what}; }});
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const [here, there] = {'[ada, "tom"]' if to == "ada" else '[tom, "ada"]'};
const first = stands(here);
// Taken out later, it does not take down what stands.
vault.change = (tab, ev) => ev;
await rest(300);
here.mesh.tryAgain(vault.idOf(there));
await until(() => vault.complete);
const {{ peer }} = here.each()[there];
await here.mesh.signal({{ actor_id: vault.idOf(there), device: peer.device, signal: {{ type: 'offer', sdp: '' }} }});
out([first, stands(here), here.stopped]);""")
    other = "tom" if to == "ada" else "ada"
    assert got == [{"ben": "connected", other: "no-keys"}, {"ben": "connected", other: "connected"}, None]


def test_another_key_under_the_same_name_ends_the_call_here():
    got = run("""
const other = await CallKeys.join(window.CallPrimitives, vault.id);
const [ada, ben] = await join('ada', 'ben');
vault.change = (tab, ev) => {
    if (ev.whole && tab.who === 'tom') ev.whole.keys[ada.mesh.tab.name] = other.publicKey;
    return ev;
};
const [tom] = await join('tom');
out([tom.stopped, tom.made, tom.mesh.seal.over, vault.log.filter((l) => l[1] === 'offer').length]);""")
    assert got == ["list", 0, True, 1]


def test_another_person_put_in_the_place_of_one_is_not_connected_to():
    """The vault gives one page a key of its own for ada, name and all. Ada's own offer does not fit it, and what is
    offered to the made-up key ada cannot open."""
    got = run("""
fast(20);
const other = await CallKeys.join(window.CallPrimitives, vault.id);
const put = (told, was) => {
    if (!told) return;
    [...(told.people || []), ...(told.joined || [])].forEach((p) => { if (p[2] === was.name) p[2] = other.name; });
    if (told.keys[was.name]) { delete told.keys[was.name]; told.keys[other.name] = other.publicKey; }
};
const [ada, ben] = await join('ada', 'ben');
vault.change = (tab, ev) => { if (tab.who === 'tom') put(ev.whole, ada.mesh.tab); return ev; };
const [tom] = await join('tom');
const at = [stands(tom).ada === 'connected', stands(ada).tom === 'connected'];
await until(() => stands(ada).tom === 'changed');
ada.mesh.tryAgain(tom.id);
await until(() => stands(tom).ada === 'changed');
out([at, stands(tom), ada.mesh.seal.given.length, tom.mesh.seal.given.length, tom.stopped]);""")
    assert got == [[False, False], {"ada": "changed", "ben": "connected"}, 1, 1, None]


def test_somebody_put_on_one_pages_list_only():
    got = run("""
const extra = await CallKeys.join(window.CallPrimitives, vault.id);
const [ada, ben] = await join('ada', 'ben');
vault.change = (tab, ev) => {
    if (ev.whole && tab.who === 'tom') {
        ev.whole.people.push(['user-900', 'kim', extra.name]);
        ev.whole.keys[extra.name] = extra.publicKey;
    }
    return ev;
};
const [tom] = await join('tom');
out([stands(tom), stands(ada), tom.mesh.shown().length, ada.mesh.shown().length]);""")
    assert got == [{"ada": "connected", "ben": "connected", "kim": "waits"}, {"ben": "connected", "tom": "connected"},
                   4, 3]


@pytest.mark.parametrize("kind, to", [("offer", "ada"), ("answer", "tom")])
def test_another_line_in_the_text_ends_that_connection_alone(kind, to):
    other = "tom" if to == "ada" else "ada"
    got = run(f"""
meddle('{other}', '{to}', '{kind}', (ev) => {{
    ev.signal.sdp += 'm=audio 9 UDP/TLS/RTP/SAVPF 111\\r\\na=mid:3\\r\\na=rtpmap:111 opus/48000/2\\r\\n';
}});
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const here = {to};
out([stands(here), here.to('{other}'), here.mesh.seal.given.length, here.stopped]);""")
    assert got == [{"ben": "connected", other: "changed"}, None, 1, None]


@pytest.mark.parametrize("kind, to", [("offer", "ada"), ("answer", "tom")])
def test_another_certificate_in_the_text_gets_no_secret(kind, to):
    other = "tom" if to == "ada" else "ada"
    got = run(f"""
fast(20);
meddle('{other}', '{to}', '{kind}', (ev) => {{
    ev.signal.sdp = ev.signal.sdp.replace(/(a=fingerprint:sha-256 )\\S+/, '$1' + Array(32).fill('AB').join(':'));
}});
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const here = {to};
const first = here.each().{other}.flows;
await until(() => stands(here).{other} === 'changed');
out([first, stands(here), here.mesh.seal.given.length, here.stopped]);""")
    assert got == [False, {"ben": "connected", other: "changed"}, 1, None]


# ---- something is wrong

def test_somebody_of_whom_nothing_opens_gets_a_new_connection():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const { link } = ada.to('ben');
const before = link.secret;
ada.mesh.seal.on.deaf(link, 1);
const first = [stands(ada), ada.made];
ada.mesh.seal.on.deaf(link, 0);
const over = stands(ada);
ada.mesh.seal.on.deaf(link, 1);
ada.mesh.seal.on.deaf(link, 2);
await until(() => vault.complete && ada.to('ben').link.secret !== before);
const again = [ada.made, vault.complete, stands(ada)];
ada.mesh.seal.on.opened(ada.to('ben').link, 'audio', 'microphone');
out([first, over, again, stands(ada)]);""")
    connected, not_heard = {"ben": "connected"}, {"ben": "cannot-hear"}
    assert got == [[not_heard, 1], connected, [2, True, not_heard], connected]


@pytest.mark.parametrize("who, state", [("ada", "failed"), ("ada", "disconnected"), ("ben", "failed")])
def test_a_connection_whose_own_encryption_ended_is_made_anew(who, state):
    """Firefox does that after another network when Chromium called it. Ben offered it; Ada answered."""
    got = run(f"""
fast(10);
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const [here, there] = {'[ada, ben]' if who == "ada" else '[ben, ada]'};
const before = [here.to(there.who).link.secret, here.to('tom').link.secret, here.made, there.made];
const {{ pc }} = here.to(there.who);
pc.goes('disconnected');                    // only the way to the other side is gone
await vault.quiet();
const waits = here.made - before[2];
pc.goes('{state}', 'failed');
pc.goes('{state}', 'failed');               // said twice
const done = await until(() => vault.complete && here.made > before[2]);
await rest(600);                            // longer than until another one could be made
const after = [here.to(there.who).link.secret, here.to('tom').link.secret];
out([waits, done, after[0] !== before[0], after[1] === before[1], here.made - before[2], there.made - before[3],
     pc.signalingState, stands(here), ada.stopped]);""")
    other = {"ben" if who == "ada" else "ada": "connected", "tom": "connected"}
    assert got == [0, True, True, True, 1, 1, "closed", other, None]


def test_encrypted_is_said_of_a_connection_that_has_been_up():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const { pc } = ada.to('ben');
const { mesh } = ada;
const said = () => [mesh.each[0].flows, mesh.each[0].connected, ada.sign.sign.dataset.state];
const up = said();
pc.goes('disconnected');
const gap = said();
// The next one has both halves and both texts, and does not come up: a certificate changed on the way to ben.
const real = pc.constructor.prototype.meets;
pc.constructor.prototype.meets = () => {};
mesh.tryAgain(ben.id);
await vault.quiet();
const { link, pc: next } = ada.to('ben');
next.goes('connecting');
const held = [link.flows, ...said()];
// Nor is it given up for a new one that would fare no better: the page tries other addresses first.
next.goes('failed', 'failed');
await vault.quiet();
held.push(ada.to('ben').pc === next);
pc.constructor.prototype.meets = real;
ada.to('ben').pc.meets();
out([up, gap, held, said()]);""")
    assert got == [[True, True, "encrypted"], [True, False, "encrypted"], [True, False, False, "making", True],
                   [True, True, "encrypted"]]


def test_a_new_connection_of_theirs_takes_the_place_of_one_about_to_be_made():
    got = run("""
fast(5);
const [ada, ben] = await join('ada', 'ben');
const [one] = ada.mesh.ones.values();
// Until one is to be made in up to four seconds.
while (!one.timers.anew) {
    if (one.peer) ada.mesh.seal.on.deaf(one.peer.link, 2);
    await rest(2);
}
const { made } = ada;
ben.mesh.tryAgain(ada.id);
const done = await until(() => ada.made > made && vault.complete);
await rest(1000);
out([done, ada.made - made, vault.complete]);""")
    assert got == [True, 1, True]


def test_new_connections_to_one_person_are_four_seconds_apart():
    got = run("""
fast(10);
const [ada, ben] = await join('ada', 'ben');
const at = [];
const { page } = ada.mesh;
const { make } = page;
page.make = (...all) => { at.push(performance.now()); return make(...all); };
// Nothing of ben's opens, and it is said again and again.
while (at.length < 3) {
    const peer = ada.to('ben');
    if (peer) { ada.mesh.seal.on.deaf(peer.link, 2); ada.mesh.seal.on.deaf(peer.link, 2); }
    await rest(5);
}
out([at[1] - at[0], at[2] - at[1], await until(() => vault.complete)]);""")
    # A timer may be a moment early.
    assert min(got[:2]) >= 3900 and got[2] is True


def test_a_connection_that_never_opens_anything_is_given_up():
    got = run("""
fast(50);
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const made = ada.made;
for (let n = 0; n < 400 && stands(ada).ben !== 'changed'; n += 1) {
    const peer = ada.to('ben');
    if (peer) ada.mesh.seal.on.deaf(peer.link, 2);
    await rest(10);
}
const given_up = [stands(ada), ada.made - made, ada.to('ben')];
ada.mesh.tryAgain(ben.id);
out([given_up, await until(() => vault.complete)]);""")
    assert got == [[{"ben": "changed", "tom": "connected"}, 5, None], True]


@pytest.mark.parametrize("why,given_up", [("stood", False), ("network", False), ("neither", True), ("unheard", True),
                                           ("a moment", True), ("two moments", True)])
def test_only_connections_that_did_not_work_count_towards_giving_one_up(why, given_up):
    """Eight times the connection's own encryption ends. Nobody here has a microphone, so no frame ever opens. Each time
    the connection had stood for a while, or this device had another network: nothing is wrong there. It counts when it
    ends within moments, or when frames come and none opens."""
    got = run(f"""
fast(50);
const [ada, ben] = await join('ada', 'ben');
let times = 0;
for (; times < 8 && stands(ada).ben !== 'changed'; times += 1) {{
    const before = ada.made;
    const peer = ada.to('ben');
    if ('{why}' === 'stood') await rest(200);                    // ten seconds
    if ('{why}' === 'network') ada.mesh.networkBack();
    if ('{why}'.endsWith('moment')) await rest(40);              // two seconds
    if ('{why}' === 'two moments') {{
        await rest(60);                                         // three, away for two, and three
        peer.pc.goes('disconnected');
        await rest(40);
        peer.pc.goes('connected');
        await rest(60);
    }}
    if ('{why}' === 'unheard') {{
        const until_then = performance.now() + 10000;
        while (performance.now() < until_then) {{ ada.mesh.seal.on.deaf(peer.link, 1); await rest(5); }}
    }}
    peer.pc.goes('failed', 'failed');
    await until(() => (ada.made > before && vault.complete) || stands(ada).ben === 'changed');
}}
out([times, stands(ada).ben]);""")
    assert got == ([6, "changed"] if given_up else [8, "connected"]), got


def test_another_network_does_not_wait_for_the_time_between_two_connections_and_makes_one():
    got = run("""
fast(5);
const [ada, ben] = await join('ada', 'ben');
const { made } = ada;
ada.to('ben').pc.goes('failed', 'failed');
await until(() => ada.made === made + 1 && vault.complete);
ada.to('ben').pc.goes('failed', 'failed');                  // too soon: it waits
await vault.quiet();
const waits = ada.made - made;
ada.mesh.networkBack();
ada.mesh.moved(ada.to('ben'));
await until(() => vault.complete && ada.made === made + 2, 300);
const at_once = ada.made - made;
await rest(1200);                                           // when the one that waited would have been made
out([waits, at_once, ada.made - made, stands(ada).ben]);""")
    assert got == [1, 2, 2, "connected"], got


def test_another_network_is_told_to_the_way_through_the_media_server_too():
    assert run("""
const [ada] = await join('ada', 'ben');
let told = 0;
ada.mesh.networkBack();                                         // there is no media server: nothing to tell
ada.mesh.room = { close: async () => {}, moved: () => { told += 1; }, out: new Map(), of: () => null,
    has: () => false, secret: { standing() {} } };
ada.mesh.networkBack();
out(told);""") == 1


def test_a_worker_that_does_not_take_a_secret_ends_the_call_here():
    got = run("""
const [ada] = await join('ada');
ada.mesh.seal.refuses = true;
await join('ben');
out([ada.stopped, ada.mesh.seal.over, ada.books.size]);""")
    assert got == ["worker", True, 0]


@pytest.mark.parametrize("why", ["worker", "alarm"])
def test_the_calls_own_trouble_ends_it_here(why):
    got = run(f"""
const [ada, ben] = await join('ada', 'ben');
ada.mesh.seal.on.trouble('{why}');
ada.mesh.seal.on.trouble('{why}');
const made = ada.made;
await ada.mesh.change(null);
ben.mesh.tryAgain(ada.id);
await vault.quiet();
out([ada.stopped, ada.mesh.seal.over, ada.made - made, ada.mesh.tab.privateKey]);""")
    assert got == [why, True, 0, None]


@pytest.mark.parametrize("people, stops", [(["ada", "ben"], None), (["ada", "ben", "tom"], "vault")])
def test_a_vault_that_does_not_answer(people, stops):
    got = run(f"""
fast(50);
const tabs = await join(...{json.dumps(people)});
const [ada] = tabs;
await until(() => performance.now() > 100000);
vault.down = true;
ada.mesh.word(vault.info());
const heard = [ada.stopped, performance.now()];
await until(() => ada.stopped || performance.now() - heard[1] > 100000);
out([heard[0], ada.stopped, ada.stopped ? performance.now() - heard[1] : 0, ada.mesh.seal.over]);""")
    assert got[:2] == [None, stops] and got[3] is bool(stops)
    # From its last answer: 75 seconds and what a beat takes.
    assert 75000 <= got[2] < 85000 if stops else True


def test_so_it_does_where_the_call_was_just_leaving_the_media_server_for_the_browsers():
    got = run("""
const [ada] = await join('ada', 'ben');
let waits = null;
ada.mesh.seal.end = (left) => { waits = left; };
const left = new Promise(() => {});
ada.mesh.room = { close: () => left };
ada.mesh.between({ people: [] });
ada.mesh.close();
out([waits === left, ada.mesh.room === null]);""")
    assert got == [True, True]


def test_the_worker_of_a_call_that_ends_waits_for_the_way_out_of_the_media_server():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const waits = [];
for (const tab of [ada, ben]) tab.mesh.seal.end = (left) => { waits.push(left); };
const left = Promise.resolve();
ada.mesh.room = { close: () => left };
ada.mesh.close();
ben.mesh.close();
out([waits.length, waits[0] === left, !waits[1]]);""")
    assert got == [2, True, True]


def test_a_page_that_slept_asks_before_it_stops():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const now = performance.now;
let slept = 0;
performance.now = () => now() + slept;
await rest(1100);
const before = ada.asked;
slept = 600000;
await until(() => ada.asked > before);
const asked = [ada.asked - before, ada.stopped];
ada.mesh.word(vault.info());                    // the vault answers
await rest(5500);
out([asked, ada.stopped]);""")
    assert got == [[1, None], None]


def test_a_tab_taken_off_the_list_asks_the_vault_at_once():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const before = ada.asked;
ada.mesh.change({ n: vault.n + 1, path: 'mesh', joined: [], left: [ada.mesh.tab.name], keys: {} });
out([before, ada.asked]);""")
    assert got == [0, 1]
