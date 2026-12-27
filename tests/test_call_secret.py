"""The secret of a group call through a media server (static/js/call_secret.js), run in Node: several tabs with their
real list, keys and frame worker, over a pretended vault and media server (tests/js/secret_of_tabs.js).

- Everybody comes to hold one secret for every change, and hears everybody by it; who left hears nobody any more.
- Whatever is lost on the way is said again; a keeper that sleeps or is gone is replaced within seconds, and changes in
  quick succession hold nobody back.
- A secret from somebody who is not the keeper, or another one for a number that has one, is not taken. A list with
  somebody on it who does not add up stops the call for this tab.
- A vault that is busy is not asked faster for it, and many tabs do not ask in the same moment.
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
const { Vault, fast, rest, waits } = require('./tests/js/secret_of_tabs.js');
const vault = new Vault();
const joins = async (...who) => {
    const tabs = [];
    for (const w of who) { tabs.push(await vault.joins(w)); await vault.agree(); }
    return tabs;
};
const out = (o) => { console.log(JSON.stringify(o)); process.exit(0); };
const count = (type, who) => vault.log.filter((l) => l[1] === type && (!who || l[0] === who)).length;
// Whether everybody in the call hears everybody else, and nobody anybody besides.
const allHear = async () => {
    await waits(1100);
    const names = vault.places.map((p) => p.who);
    const should = names.flatMap((a) => names.filter((b) => b !== a).map((b) => `${a}>${b}`)).sort();
    return JSON.stringify((await vault.talk()).sort()) === JSON.stringify(should);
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


def test_everybody_holds_one_secret_and_hears_the_others():
    got = run("""
        const [ada, ben, cyd] = await joins('ada', 'ben', 'cyd');
        const three = await allHear();
        const sealed = [ada, ben, cyd].map((p) => p.gave.at(-1));
        // The one who made the secrets leaves: nobody has to pair for the next one.
        const pairs = count('pair');
        vault.leaves(ada);
        const took = await vault.agree();
        out({ three, sealed, took, two: await allHear(), pairs: count('pair') - pairs, over: vault.tookOver });
    """)
    assert got["three"] and got["two"] and got["sealed"] == [3, 3, 3]
    assert got["took"] < 1000 and got["pairs"] == 0 and got["over"] == 0


def test_a_new_secret_is_used_as_soon_as_everybody_has_it():
    """Told of another number, or before the secret is here, a tab changes nothing."""
    got = run("""
        const [ada, ben] = await joins('ada', 'ben');
        await waits(1100);
        // The number of the secret a frame of this tab is sealed under: the frame's second byte is four times that.
        const seals = async (one) => (await one.through('out', [1, 2, 3]))[1] / 4;
        const before = await seals(ada);
        vault.change = (tab, event, told) => (event === 'held' ? null : told);
        await joins('cyd');
        await waits(100);                                        // the marks are on their way
        const waiting = await seals(ada);
        ada.secret.held({ n: 2 }); ada.secret.held({ n: 4 }); ada.secret.held({}); ada.secret.held(null);
        const others = [...ada.held];
        vault.change = (tab, event, told) => told;
        ada.secret.held({ n: 3 });
        const now = await seals(ada);
        out({ before, waiting, now, others, said: ada.held, hears: await allHear() });
    """)
    assert (got["before"], got["waiting"], got["now"]) == (2, 2, 3), got
    assert 3 not in got["others"] and got["said"] == [*got["others"], 3] and got["hears"], got


def test_who_left_hears_nobody_and_is_heard_by_nobody():
    """They kept every secret they had, and the media server still hands them everything."""
    got = run("""
        const [ada, ben, cyd] = await joins('ada', 'ben', 'cyd');
        const before = await allHear();
        vault.places = vault.places.filter((p) => p !== cyd);
        vault.moves([], [cyd]);
        await vault.agree();
        await waits(2500);
        const frame = await ada.through('out', [1, 2, 3]);
        const theirs = await cyd.through('out', [1, 2, 3]);
        out({ before, hears: !!await cyd.through(ada.name, frame), ben: !!await ben.through(ada.name, frame),
            sent: !!theirs, heard: !!await ben.through(cyd.name, theirs) });
    """)
    assert got == {"before": True, "hears": False, "ben": True, "sent": True, "heard": False}


@pytest.mark.parametrize("what,who", [("pair", "cyd"), ("pair", "ada"), ("secret", "cyd"), ("change", "cyd")])
def test_a_message_lost_on_the_way_is_made_good_without_another_keeper(what, who):
    """The first message of one kind to one tab never arrives: the offer, its answer, the secret, or the change."""
    got = run("""
        const [ada, ben] = await joins('ada', 'ben');
        let lost = 0;
        vault.change = (tab, event, told) => {
            if (tab.who === '%s' && event === '%s' && !lost) { lost += 1; return null; }
            return told;
        };
        const cyd = await vault.joins('cyd');
        if ('%s' === 'change') await vault.joins('dan');
        const took = await vault.agree();
        out({ lost, took, hear: await allHear(), over: vault.tookOver });
    """ % (who, what, what))
    assert got["lost"] == 1 and got["hear"] and got["over"] == 0
    assert got["took"] is not None and got["took"] < 4000


def test_a_keeper_asleep_is_replaced_and_so_is_the_next():
    got = run("""
        const all = await joins('ada', 'ben', 'cyd', 'dan');
        all[0].asleep = true;
        vault.answers = (tab) => (tab.asleep ? { status: 503 } : null);
        all[1].asleep = true;
        const awake = [all[2], all[3]];
        const eve = await vault.joins('eve');
        const from = performance.now();
        const have = () => [...awake, eve].every((p) => p.secret.holds === vault.n);
        while (!have() && performance.now() - from < 20000) await rest(3);
        const took = performance.now() - from;
        await waits(1100);
        const heard = await vault.talk([...awake, eve]);
        out({ took, over: vault.tookOver, heard: ['cyd>dan', 'cyd>eve', 'dan>cyd', 'dan>eve', 'eve>cyd', 'eve>dan']
            .every((one) => heard.includes(one)), paused: [...awake, eve].map((p) => p.paused) });
    """)
    # Named after 4 s and then every 2.5 s: before the ten seconds after which sending stops.
    assert got["over"] == 2 and got["heard"] and got["paused"] == [False] * 3
    assert 4000 <= got["took"] < 9500


def test_the_keeper_and_the_next_leave_together():
    got = run("""
        const all = await joins('ada', 'ben', 'cyd', 'dan', 'eve');
        vault.leaves(all[0], all[1]);
        const took = await vault.agree();
        out({ took, hear: await allHear(), over: vault.tookOver });
    """)
    assert got["hear"] and got["over"] == 0 and got["took"] < 4000


def test_a_join_each_second_holds_nobody_back():
    """Eight come within four seconds. The keeper gathers what comes within a second of its last secret."""
    got = run("""
        const [ada] = await joins('ada');
        const coming = [];
        for (const who of ['ben', 'cyd', 'dan', 'eve', 'fay', 'gus', 'hal', 'ida']) {
            coming.push(vault.joins(who));
            await waits(500);
        }
        const tabs = await Promise.all(coming);
        await vault.agree();
        // Four leave within a second, the first when the last secret is older than that: one secret at once, and one
        // for the three others together, a second later.
        await waits(1100);
        const before = vault.n;
        const from = performance.now();
        for (const n of [0, 2, 4, 6]) { vault.leaves(tabs[n]); await waits(200); }
        await vault.agree();
        const took = performance.now() - from;
        out({ took, hear: await allHear(), over: vault.tookOver, left: vault.n - before,
            made: new Set(vault.sent.filter((n) => n > before)).size });
    """)
    assert got["hear"] and got["over"] == 0 and 1000 <= got["took"] < 1500, got
    assert got["left"] == 4 and got["made"] == 2, got


def test_twelve_come_at_once_and_do_not_all_ask_in_the_same_moment():
    """The keeper sleeps, so everybody has to ask. In a call of more than ten each waits a time of its own."""
    got = run("""
        const [ada, ben] = await joins('ada', 'ben');
        const more = await Promise.all(['c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm'].map((w) => (
            vault.joins(w))));
        const together = await vault.agree();
        const hear = await allHear();
        const others = vault.places.filter((p) => p !== ada);
        others.forEach((p) => { p.said = []; });
        ada.asleep = true;
        vault.answers = (tab, data) => (tab.asleep || data.type === 'no-secret' ? { status: 503, wait: 1000 } : null);
        const eve = await vault.joins('eve');
        await waits(9000);
        vault.answers = (tab) => (tab.asleep ? { status: 503 } : null);
        const from = performance.now();
        while (!others.every((p) => p.secret.holds === vault.n) && performance.now() - from < 20000) await rest(3);
        const asks = others.flatMap((p) => p.said.filter((d) => d.type === 'no-secret'));
        out({ together, hear, came: others.every((p) => p.secret.holds === vault.n),
            took: performance.now() - from, asks: asks.length, over: vault.tookOver });
    """)
    assert got["together"] < 9000 and got["hear"]
    assert got["came"] and got["took"] < 9000
    assert got["over"] == 1 and got["asks"] <= 6


def test_a_new_keeper_who_sleeps_is_reported_sooner_than_the_first():
    """Everybody has a pair secret with the next one already, so its secret is waited for 2.5 s and not 4."""
    got = run("""
        const [ada, ben, cyd, dan] = await joins('ada', 'ben', 'cyd', 'dan');
        ada.asleep = ben.asleep = true;
        vault.answers = (tab) => (tab.asleep ? { status: 503 } : null);
        const awake = [cyd, dan, await vault.joins('eve')];
        await waits(300);
        vault.leaves(ada);                    // and ben is the keeper, while the secret for eve is still missing
        const from = performance.now();
        while (!awake.every((p) => p.secret.holds === vault.n) && performance.now() - from < 20000) await rest(3);
        const asked = awake.flatMap((p) => p.said.filter((d) => d.type === 'no-secret').map((d) => d.at - from));
        out({ first: Math.min(...asked), took: performance.now() - from, over: vault.tookOver });
    """)
    assert 2500 <= got["first"] < 2700 and got["took"] < 3500 and got["over"] == 1, got


def test_a_busy_vault_is_asked_less_often_not_more():
    got = run("""
        const [ada, ben, cyd] = await joins('ada', 'ben', 'cyd');
        Math.random = () => 0;                // the shortest pauses: together less than makes a keeper silent
        const at = [];
        vault.answers = (tab, data) => {
            if (data.type !== 'secrets') return null;
            at.push(performance.now());
            return at.length < 4 ? { status: 503, wait: 200 } : null;
        };
        await vault.joins('dan');
        const took = await vault.agree();
        const pauses = at.slice(1).map((t, i) => t - at[i]);
        out({ took, tries: at.length, pauses, over: vault.tookOver });
    """)
    assert got["took"] is not None and got["over"] == 0
    assert got["tries"] >= 4 and got["pauses"][0] >= 300 and got["pauses"][2] > got["pauses"][0]


def test_only_the_keeper_of_that_number_gives_a_secret_and_only_one():
    got = run("""
        const [ada, ben, cyd] = await joins('ada', 'ben', 'cyd');
        const kept = [];
        vault.change = (tab, event, told) => {
            if (event === 'secret' && tab === cyd) { kept.push(told); return null; }
            return told;
        };
        const before = cyd.secret.holds;
        const dan = await vault.joins('dan');
        while (!kept.length) await rest(3);
        // As if it came from the next in line, who is paired with everybody too; then in another's place.
        const real = kept[0];
        await cyd.secret.secret({ ...real, from: ben.name });
        const byNext = cyd.secret.holds;
        await cyd.secret.secret({ ...real, sealed: dan.name.slice(0, 80).padEnd(80, 'A') });
        const changed = cyd.secret.holds;
        await cyd.secret.secret(real);
        const right = cyd.secret.holds;
        const number = cyd.gave.length;
        await cyd.secret.secret(real);
        out({ before, byNext, changed, right, n: vault.n, again: cyd.gave.length - number, stopped: cyd.stopped });
    """)
    assert got["byNext"] == got["changed"] == got["before"] == 3
    assert got["right"] == got["n"] == 4 and got["again"] == 0 and got["stopped"] is None


def test_a_secret_that_comes_before_its_list_or_before_the_answer_waits_for_it():
    got = run("""
        const [ada, ben] = await joins('ada', 'ben');
        let late = [];
        vault.change = (tab, event, told) => {
            if (tab === ben && event === 'change') { setTimeout(() => ben.list.change(told), 400); return null; }
            if (tab.who === 'cyd' && event === 'pair' && told.kind === 'answer') {
                setTimeout(() => tab.secret.pair(told), 400);
                return null;
            }
            return told;
        };
        const cyd = await vault.joins('cyd');
        const from = performance.now();
        const took = await vault.agree();
        out({ took, hear: await allHear(), asks: count('no-secret'), halves: count('pair', 'cyd') });
    """)
    assert got["hear"] and got["asks"] == 0 and got["halves"] == 2 and got["took"] < 1900


def test_a_tab_out_of_step_is_mended_and_says_its_mark_until_then():
    got = run("""
        const [ada, ben, cyd] = await joins('ada', 'ben', 'cyd');
        // The vault notes another mark for cyd than the one she sent, and does nothing for it the first time.
        const real = vault.marks.bind(vault);
        const takesOver = vault.takesOver.bind(vault);
        let turns = 0;
        vault.takesOver = () => { turns += 1; if (turns > 1) takesOver(); };
        vault.marks = (tab, data) => {
            const wrong = tab === cyd && data.n === 4;
            if (wrong && cyd.isOut) takesOver();
            real(tab, wrong ? { ...data, tag: 'x' } : data);
        };
        const dan = await vault.joins('dan');
        while (!cyd.isOut) await rest(3);
        await waits(100);
        const shown = ben.secret.out.get(cyd.name);
        const from = performance.now();
        while (cyd.isOut && performance.now() - from < 12000) await rest(3);
        await waits(100);
        out({ shown, took: performance.now() - from, after: ben.secret.out.size, over: vault.tookOver,
            hear: await allHear() });
    """)
    assert got["shown"] == "out" and got["after"] == 0 and got["hear"]
    assert 2000 < got["took"] < 6000


def test_who_is_out_of_step_is_read_from_the_whole_list_too():
    """Whoever comes later never heard it, and a message about it may be lost."""
    got = run("""
        const [ada, ben] = await joins('ada', 'ben');
        const [mine, his] = [ada.name, ben.name];
        const whole = vault.whole.bind(vault);
        let names = [his];
        vault.whole = (tab) => ({ ...whole(tab), out: names });
        const cyd = await vault.joins('cyd');
        await vault.agree();
        const seen = [cyd.secret.out.get(his)];
        // The word that he is in step again does not reach ada and cyd; their next reading says it.
        await ada.list.readNow();
        seen.push(ada.secret.out.get(his));
        names = [];
        await ada.list.readNow();
        seen.push(ada.secret.out.size);
        // He himself says his mark again for as long as he is out of step.
        names = [his];
        const from = ben.said.length;
        await ben.list.readNow();
        await waits(12000);
        const marks = ben.said.slice(from).filter((one) => one.type === 'tag').length;
        // What was heard while the list was on its way is newer than the list.
        names = [];
        const reads = ada.list.readNow();
        await new Promise((go) => { setImmediate(go); });           // it is under way
        ada.secret.step({ name: cyd.name, step: 'cause' });
        await reads;
        seen.push(ada.secret.out.get(cyd.name));
        names = [cyd.name];
        await ada.list.readNow();
        seen.push(ada.secret.out.get(cyd.name));
        out({ seen, marks, stopped: [ada, ben, cyd].map((one) => one.stopped) });
    """)
    assert got["seen"] == ["out", "out", 0, "cause", "cause"] and got["stopped"] == [None] * 3
    assert 2 <= got["marks"] <= 8


@pytest.mark.parametrize("answer", ["new Promise(() => {})", "Promise.reject({ status: 429, wait: 5000 })"],
                         ids=["none", "busy"])
def test_a_vault_slow_to_take_the_secrets_does_not_hold_up_the_keepers_next_change(answer):
    """Mutation: waited for in the turn, the change after it is not taken within ten seconds, and the keeper's page
    says that the call stopped on this device."""
    got = run("""
        const [ada, ben, cyd] = await joins('ada', 'ben', 'cyd');
        const { keeper } = vault;
        const send = keeper.secret.on.send;
        let tries = 0;
        keeper.secret.on.send = (data) => {
            if (data.type !== 'secrets') return send(data);
            tries += 1;
            return """ + answer + """;
        };
        vault.joins('dan');
        await waits(3000);
        vault.leaves(cyd);
        await waits(100);
        const soon = keeper.secret.list.people.length;
        await waits(12000);
        out({ soon, tries, stopped: keeper.stopped, behind: vault.n - keeper.list.n });
    """)
    assert got["soon"] == 3 and got["tries"] and got["stopped"] is None and got["behind"] == 0


def test_an_answer_that_never_comes_holds_up_nobody_who_joins_after():
    """The vault never answers the first message with secrets of a number. Mutation: whoever is paired after it, under
    the same number, waits for that answer, and the keeper is taken for silent."""
    got = run("""
        await joins('ada', 'ben', 'cyd', 'dan', 'eve');
        const { keeper } = vault;
        const { on } = keeper.secret;
        const send = on.send;
        const taken = [];
        on.send = (data) => {
            if (data.type !== 'secrets') return send(data);
            taken.push(data.n);
            return taken.length === 1 ? new Promise(() => {}) : send(data);
        };
        keeper.secret.giving.set('nobody', { number: keeper.secret.made, sealed: 'x' });
        keeper.secret.gives();
        const { ben } = Object.fromEntries(vault.places.map((one) => [one.who, one]));
        await rest(5);
        keeper.secret.giving.set(ben.name, { number: keeper.secret.made, sealed: 'y' });
        const from = performance.now();
        keeper.secret.gives();
        while (taken.length < 2 && performance.now() - from < 20000) await rest(2);
        out({ taken: taken.length, took: performance.now() - from, same: taken[0] === taken[1] });
    """)
    assert got["taken"] == 2 and got["same"] and got["took"] < 4000


def test_a_list_that_does_not_add_up_stops_this_tab_and_no_other():
    got = run("""
        const [ada, ben, cyd] = await joins('ada', 'ben', 'cyd');
        const stranger = 'S'.repeat(64);
        vault.change = (tab, event, told) => (
            tab === cyd && event === 'change' ? { ...told, keeper: stranger } : told);
        const whole = vault.whole.bind(vault);
        vault.whole = (tab) => (tab === cyd ? { ...whole(), keeper: stranger } : whole());
        const dan = await vault.joins('dan');
        while (!cyd.stopped) await rest(3);
        out({ cyd: cyd.stopped, others: [ada, ben, dan].map((p) => p.stopped), held: cyd.secret.holds });
    """)
    assert got == {"cyd": "list", "others": [None] * 3, "held": 3}


def test_nothing_goes_out_when_no_new_secret_comes_after_somebody_left():
    got = run("""
        const [ada, ben, cyd, dan] = await joins('ada', 'ben', 'cyd', 'dan');
        await allHear();
        vault.change = (tab, event, told) => (event === 'secret' ? null : told);
        vault.takesOver = () => {};
        vault.leaves(cyd);
        await waits(8000);
        const soon = (await vault.talk([ben])).length;
        await waits(3000);
        const then = (await vault.talk([ben, dan])).length;
        const paused = [ben, dan].map((p) => p.paused);
        const without = ben.secret.without;
        vault.change = (tab, event, told) => told;
        await vault.joins('eve');
        await vault.agree();
        out({ soon, then, paused, without, after: await allHear() });
    """)
    assert got["soon"] == 1 and got["then"] == 0 and got["paused"] == [True, True]
    assert got["without"] > 10000 and got["after"]
