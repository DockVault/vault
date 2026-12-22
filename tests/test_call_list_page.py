"""Who is in an encrypted call of several people, as a tab knows it (static/js/call_list.js), run in Node.

- Only the next number is taken; one missed, or a change that does not fit, makes the tab read the whole list.
- A list that does not add up ends it, and it says so.
- A change counts only once whoever listens has answered, and the next one waits for that; no answer in time is said.
- Who left is off the list at once.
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
const CallList = require('./static/js/call_list.js');
const out = (o) => console.log(JSON.stringify(o));
const name = (who) => who.padEnd(64, 'x');
const key = (who) => 'key of ' + who;
const me = { person: 'id-ada', name: name('ada'), key: key('ada') };
const one = (who, tab) => ['id-' + who, who, name(tab || who)];
const keys = (...tabs) => Object.fromEntries(tabs.map((tab) => [name(tab), key(tab)]));
const mesh = (n, ...who) => ({ n, path: 'mesh', people: who.map((w) => one(w)), keeper: null, next: null, out: [],
                               keys: keys(...who) });
const change = (n, joined, left, more) => ({ n, path: 'mesh', joined: joined.map((w) => one(w)), left: left.map(name),
                                             keeper: null, next: null, keys: keys(...joined), ...more });
// A list with a vault behind it: ``vault.whole`` is what it reads, ``told`` what whoever listens was told.
function make(more) {
    const it = { vault: { whole: null, reads: 0 }, told: [], failed: [] };
    it.list = new CallList.List({
        me, paths: ['mesh', 'server'],
        read: async () => { it.vault.reads += 1; if (!it.vault.whole) throw new Error('no'); return it.vault.whole; },
        fits: async (k, n) => k === key(n.replace(/x+$/, '')),
        changed: async (c) => { it.told.push(c); },
        failed: (why) => { it.failed.push(why); },
        ...more,
    });
    it.here = () => it.list.people.map((p) => p.shown);
    return it;
}
const names = (people) => people.map((p) => p.shown);
const rest = (ms) => new Promise((go) => setTimeout(go, ms));
"""


def run(script):
    node = shutil.which("node")
    if not node:
        if os.environ.get("CI"):
            pytest.fail("Node.js is needed for this test in CI")
        pytest.skip("Node.js is not installed")
    r = subprocess.run([node, "-"], input=PRELUDE + "(async () => {" + script + "})();", capture_output=True,
                       text=True, encoding="utf-8", cwd=ROOT, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_the_list_of_the_join_and_the_changes_after_it():
    got = run("""
const it = make();
const first = await it.list.begin(mesh(3, 'ben', 'ada'));
const second = await it.list.change(change(4, ['tom'], []));
const third = await it.list.change(change(5, [], ['ben']));
out({ taken: [first, second, third], here: it.here(), n: it.list.n, path: it.list.path, reads: it.vault.reads,
      told: it.told.map((c) => [c.n, c.was, names(c.joined), names(c.left), names(c.people)]),
      others: names(it.list.others), key: it.list.of('id-tom').key, failed: it.failed,
      has: ['ada', 'ben', 'tom'].map((w) => it.list.has(name(w))), keeper: it.list.keeper });""")
    assert got == {
        "taken": [True, True, True], "here": ["ada", "tom"], "n": 5, "path": "mesh", "reads": 0,
        "told": [[3, None, ["ben", "ada"], [], ["ben", "ada"]], [4, "mesh", ["tom"], [], ["ben", "ada", "tom"]],
                 [5, "mesh", [], ["ben"], ["ada", "tom"]]],
        "others": ["tom"], "key": "key of tom", "failed": [], "has": [True, False, True], "keeper": None,
    }


def test_a_number_heard_before_changes_nothing():
    got = run("""
const it = make();
await it.list.begin(mesh(3, 'ben', 'ada'));
const again = [await it.list.change(change(3, ['tom'], [])), await it.list.change(change(2, [], ['ben'])),
               it.vault.reads];
it.vault.whole = mesh(2, 'ada');
again.push(await it.list.readNow());
out([again, it.here(), it.list.n, it.told.length, it.failed]);""")
    assert got == [[False, False, 0, False], ["ben", "ada"], 3, 1, []]


@pytest.mark.parametrize("told", [
    "change(5, ['tom'], [])",                                                   # one was missed
    "change(4, ['tom'], ['kim'])",                                              # somebody left who was not here
    "change(4, ['ben'], [])",                                                   # a second time the same person
    "{ ...change(4, ['tom'], []), joined: [['id-ben', 'ben', name('tom')]] }",  # a second key for one person
    "{ ...change(4, ['tom'], []), keys: {} }",                                  # without the full key
    "{ ...change(4, ['tom'], []), keeper: name('ben') }",                       # nobody makes the secret here
    "{ ...change(4, ['tom'], []), path: 'elsewhere' }",
    "{ ...change(4, [], []), left: null }",
    "change(4, [], ['ada'])",                                                   # this tab itself
    "null",
])
def test_a_change_that_does_not_fit_makes_the_tab_read_the_whole_list(told):
    got = run(f"""
const it = make();
await it.list.begin(mesh(3, 'ben', 'ada'));
it.vault.whole = mesh(6, 'ada', 'tom', 'kim');
const taken = await it.list.change({told});
out([taken, it.vault.reads, it.here(), it.list.n, names(it.told[1].left), names(it.told[1].joined), it.failed]);""")
    assert got == [True, 1, ["ada", "tom", "kim"], 6, ["ben"], ["tom", "kim"], []]


@pytest.mark.parametrize("whole", [
    "mesh(4, 'ben', 'tom')",                                                        # this tab is not on it
    "{ ...mesh(4, 'ada'), people: [['id-kim', 'ada', name('ada')]] }",              # its key is somebody else's
    "{ ...mesh(4, 'ada', 'ben'), people: [one('ada'), one('ben'), one('ben', 'tom')] }",    # two keys, one person
    "{ ...mesh(4, 'ada', 'ben'), people: [one('ada'), one('ben'), one('tom', 'ben')] }",    # one key, two people
    "mesh(4, 'ada', 'a', 'b', 'c', 'd', 'e', 'f')",                                 # seven
    "{ ...mesh(4, 'ada', 'ben'), keys: { [name('ben')]: key('tom') } }",            # not the key of that name
    "{ ...mesh(4, 'ada', 'ben'), keys: { [name('ada')]: key('ben') } }",            # another key for this tab
    "{ ...mesh(4, 'ada', 'ben'), keeper: name('ben') }",
    "{ ...mesh(4, 'ada'), path: 'elsewhere' }",
    "{ ...mesh(4, 'ada'), people: [['id-ada', 'ada', 'short']] }",
    "{ ...mesh(4, 'ada'), people: null }",
    "{ ...mesh(4, 'ada'), n: '4' }",
    "mesh(3, 'ada', 'ben', 'tom')",                                                 # one number, two lists
    "{}",
])
def test_a_whole_list_that_does_not_add_up_ends_it(whole):
    got = run(f"""
const it = make();
await it.list.begin(mesh(3, 'ada', 'ben'));
it.vault.whole = {whole};
const read = await it.list.readNow();
it.vault.whole = mesh(9, 'ada', 'ben', 'tom');
const after = [await it.list.readNow(), await it.list.change(change(4, ['tom'], []))];
out([read, it.failed, after, it.told.length, it.list.has(name('ben'))]);""")
    assert got == [False, ["list"], [False, False], 1, False]


def test_the_first_list_has_to_add_up_too():
    got = run("""
const it = make();
const taken = await it.list.begin({ ...mesh(3, 'ada', 'ben'), keys: { [name('ben')]: key('tom') } });
out([taken, it.failed, it.told.length]);""")
    assert got == [False, ["list"], 0]


def test_a_person_without_a_key_between_browsers_is_told_with_none():
    got = run("""
const it = make();
await it.list.begin({ ...mesh(3, 'ada', 'ben'), keys: keys('ada') });
out([it.list.of('id-ben').key, it.list.of('id-ada').key, it.failed]);""")
    assert got == [None, "key of ada", []]


def test_who_makes_the_secret_and_who_is_next():
    got = run("""
const through = (n, who, keeper, next, ...full) => ({ n, path: 'server', people: who.map((w) => one(w)), out: [],
    keeper: name(keeper), next: next && name(next), keys: keys(...full) });
const it = make();
await it.list.begin(through(3, ['ben', 'tom', 'ada'], 'ben', 'tom', 'ben', 'tom'));
const at = () => [it.list.keeper, it.list.next].map((p) => p && [p.shown, p.key]);
const first = at();
// Ben left: tom makes it now, and ada is next. Her own key is not needed, tom's was given before.
await it.list.change({ n: 4, path: 'server', joined: [], left: [name('ben')], keeper: name('tom'), next: name('ada'),
                       keys: {} });
const second = at();
// Kim is named without her key: read, and there it stands.
it.vault.whole = through(6, ['tom', 'ada', 'kim'], 'kim', 'tom', 'kim', 'tom');
await it.list.change({ n: 5, path: 'server', joined: [one('kim')], left: [], keeper: name('kim'), next: name('tom'),
                       keys: {} });
const third = [at(), it.vault.reads, it.list.n];
// A whole list with somebody who is not on it, or without their key.
const bad = [];
for (const whole of [through(7, ['tom', 'ada'], 'kim', 'tom', 'kim', 'tom'), through(7, ['tom', 'ada', 'lea'], 'lea',
             'tom', 'tom'), { ...through(7, ['tom', 'ada'], 'tom', 'ada', 'tom'), keeper: null },
             through(7, ['tom', 'ada'], 'tom', 'tom', 'tom'), through(6, ['tom', 'ada', 'kim'], 'tom', 'kim', 'kim',
             'tom')]) {
    const other = make();
    await other.list.begin(through(6, ['tom', 'ada', 'kim'], 'kim', 'tom', 'kim', 'tom'));
    other.vault.whole = whole;
    await other.list.readNow();
    bad.push(other.failed);
}
out([first, second, third, bad]);""")
    tom, kim = ["tom", "key of tom"], ["kim", "key of kim"]
    assert got == [[["ben", "key of ben"], tom], [tom, ["ada", "key of ada"]], [[kim, tom], 1, 6], [["list"]] * 5]


def test_the_call_goes_another_way():
    """From a media server to the browsers: the change names the keys of whoever came, so the whole list is read for
    the others'."""
    got = run("""
const it = make();
await it.list.begin({ n: 3, path: 'server', people: ['ben', 'tom', 'kim', 'ada'].map((w) => one(w)), out: [],
    keeper: name('ben'), next: name('tom'), keys: keys('ben', 'tom') });
it.vault.whole = mesh(4, 'ben', 'tom', 'kim', 'ada');
await it.list.change(change(4, [], []));
const last = it.told[1];
out([it.list.path, last.was, last.path, last.joined, last.left, last.people.map((p) => p.key), it.vault.reads]);""")
    assert got == ["mesh", "server", "mesh", [], [], [f"key of {w}" for w in ("ben", "tom", "kim", "ada")], 1]


def test_a_page_that_goes_one_way_only_does_not_take_the_other():
    got = run("""
const it = make({ paths: ['mesh'] });
await it.list.begin(mesh(3, 'ada', 'ben'));
it.vault.whole = { ...mesh(4, 'ada', 'ben'), path: 'server', keeper: name('ben'), next: name('ada') };
await it.list.change({ n: 4, path: 'server', joined: [], left: [], keeper: name('ben'), next: name('ada'), keys: {} });
out([it.failed, it.told.length]);""")
    assert got == [["list"], 1]


def test_a_change_counts_once_whoever_listens_has_answered():
    got = run("""
let go = null;
const seen = [];
const it = make({ changed: (c) => { seen.push(c.n); return c.n === 4 ? new Promise((g) => { go = g; }) : null; } });
await it.list.begin(mesh(3, 'ada', 'ben'));
const one4 = it.list.change(change(4, ['tom'], ['ben']));
const one5 = it.list.change(change(5, ['kim'], []));
await rest(30);
// Ben is off it at once, tom is not on it yet, and the change after waits.
const during = [seen.slice(), it.list.n, ['ben', 'tom'].map((w) => it.list.has(name(w)))];
go();
await one4; await one5;
out([during, seen, it.list.n, ['ben', 'tom', 'kim'].map((w) => it.list.has(name(w)))]);""")
    assert got == [[[3, 4], 3, [False, False]], [3, 4, 5], 5, [False, True, True]]


@pytest.mark.parametrize("answer", ["new Promise(() => {})", "Promise.reject(new Error('no'))"])
def test_no_answer_or_an_error_of_whoever_listens_is_said(answer):
    got = run(f"""
const real = setTimeout;
globalThis.setTimeout = (fn, ms) => real(fn, ms === CallList.LISTEN_MS ? 20 : ms);
const it = make({{ changed: (c) => (c.n === 4 ? {answer} : null) }});
await it.list.begin(mesh(3, 'ada', 'ben'));
const taken = await it.list.change(change(4, ['tom'], []));
out([taken, it.failed, it.list.n, it.list.has(name('ben')), await it.list.change(change(5, ['kim'], []))]);""")
    assert got == [False, ["slow"], 3, False, False]


def test_a_key_that_cannot_be_looked_at_ends_the_list():
    got = run("""
const it = make({ fits: async () => { throw new Error('no'); } });
out([await it.list.begin(mesh(3, 'ada', 'ben')), it.failed, it.told.length]);""")
    assert got == [False, ["list"], 0]


def test_a_higher_number_in_the_vaults_answer_makes_the_tab_read():
    got = run("""
const it = make();
await it.list.begin(mesh(3, 'ada', 'ben'));
await it.list.heard(3);
await it.list.heard(undefined);
const before = it.vault.reads;
it.vault.whole = mesh(5, 'ada');
await it.list.heard(5);
out([before, it.vault.reads, it.here(), it.list.n]);""")
    assert got == [0, 1, ["ada"], 5]


def test_a_list_that_could_not_be_read_is_asked_for_again():
    got = run("""
const real = setTimeout;
globalThis.setTimeout = (fn, ms) => real(fn, ms === 2000 ? 10 : ms);
const it = make();
await it.list.begin(mesh(3, 'ada', 'ben'));
await it.list.change(change(5, [], ['ben']));
const before = [it.vault.reads, it.list.n];
it.vault.whole = mesh(5, 'ada');
await rest(60);
const after = [it.vault.reads, it.here()];
// Not for ever: then the vault's next number brings it.
it.vault.whole = null;
await it.list.heard(6);
await rest(200);
out([before, after, it.vault.reads, it.failed]);""")
    assert got == [[1, 3], [2, ["ada"]], 6, []]


def test_the_name_shown_stays_while_somebody_is_in_the_call():
    got = run("""
const it = make();
await it.list.begin(mesh(3, 'ada', 'ben'));
// Ben goes to another window, and the vault calls him something else.
await it.list.change({ ...change(4, ['tom'], ['ben']), joined: [['id-ben', 'Benjamin', name('tom')]] });
const moved = [it.list.of('id-ben').shown, it.list.of('id-ben').name === name('tom')];
await it.list.change(change(5, [], ['tom']));
await it.list.change({ ...change(6, ['tom'], []), joined: [['id-ben', 'Benjamin', name('tom')]] });
out([moved, it.list.of('id-ben').shown]);""")
    assert got == [["ben", True], "Benjamin"]
