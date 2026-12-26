"""What an encrypted group call says about itself, and its check (static/js/group_call_sign.js), run in Node: up to six
tabs with their real keys and rounds, each with its own tiles, over a pretended vault (tests/js/mesh_of_tabs.js).

- Every tile has a number of its own, the same one on every screen. "Checked" only when this person heard all of them.
- Who joins, leaves or comes back from another window changes what is said, and nobody is taken for checked by it.
- Two "Different" for one person turn that tile and the call red. Nothing later takes the red off, and a line stays for
  the call when that person leaves.
- What others pressed is said as theirs. A press for a number that has just changed does not count.
- A page that takes no part, or sends something else, is named, and no number is shown.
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

PRELUDE = r"""
const { Vault, fast, rest } = require('./tests/js/mesh_of_tabs.js');
const vault = new Vault();
fast(10);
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
const HOLD = 320;           // the three seconds of the buttons, ten times as fast
const box = (tab, who) => tab.sign.boxes.get(vault.idOf(who));
const seen = (node) => !node.hidden && (!node.parentNode || seen(node.parentNode));
const text = (node) => (seen(node) ? node.textContent : null);
// What the call says, and what each tile says.
const call = (tab) => text(tab.sign.checked);
const tile = (tab, who) => [box(tab, who).node.dataset.state, text(box(tab, who).status)];
const note = (tab) => [tab.sign.note.dataset.say, tab.sign.note.textContent];
const lines = (tab) => tab.sign.notes.children.map((n) => n.textContent);
// The numbers on one screen: this person's own first.
const numbers = (tab, ...who) => [text(tab.sign.own.number), ...who.map((w) => text(box(tab, w).number))];
const click = async (button) => {
    if (button.disabled || !seen(button)) return false;
    button.click();
    await vault.quiet();
    return true;
};
const press = (tab, who, what) => click(box(tab, who)[what]);
const check = async (tab) => { const went = await click(tab.sign.button); await rest(HOLD); return went; };
"""

LISTENING = "Somebody may be listening. Leave this call and do not use it for anything private."
EARLIER = "A number was different earlier in this call."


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


# ---- the sign, and a check that goes right

def test_the_sign_before_and_after_somebody_is_there():
    got = run("""
vault.change = (tab, ev) => (ev.signal ? null : ev);
const [ada] = await join('ada');
const alone = seen(ada.sign.strip);
const [ben] = await join('ben');
const making = [text(ada.sign.signText), ada.sign.sign.dataset.state, call(ada), seen(ada.sign.button)];
vault.change = (tab, ev) => ev;
await rest(HOLD);
ada.mesh.tryAgain(ben.id);
await until(() => vault.complete);
await vault.quiet();
out([alone, making, text(ada.sign.signText), ada.sign.sign.dataset.state, call(ada), seen(ada.sign.button)]);""")
    assert got == [False, ["Setting up encryption", "making", None, False],
                   "Encrypted between the people in this call", "encrypted", "Not checked", True]


def test_every_screen_shows_the_same_number_on_a_persons_tile():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
await check(ada);
const [a, b, t] = [numbers(ada, 'ben', 'tom'), numbers(ben, 'ada', 'tom'), numbers(tom, 'ada', 'ben')];
out([a, [b[1], b[0], b[2]], [t[1], t[2], t[0]], note(ada), text(ada.sign.own.node)]);""")
    ada, ben, tom, told, own = got
    assert ada == ben == tom and len(set(ada)) == 3 and all(re.fullmatch(r"\d{4} \d{4}", n) for n in ada)
    assert told == ["read", "Each of you reads the number on your own picture aloud, one after the other. Compare what "
                            "you hear with the number on that person's picture."]
    assert own == f"Read your number aloud{ada[0]}Do not send it in the chat."


def test_checked_with_one_then_with_everyone():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const before = [seen(box(ada, 'tom').node), call(ada)];
await check(ada);
await press(ada, 'ben', 'same');
const one = [call(ada), tile(ada, 'ben'), tile(ada, 'tom'), box(ada, 'ben').same.disabled, note(ada)[0]];
await press(ada, 'tom', 'same');
const all = [call(ada), ada.sign.node.dataset.state, tile(ada, 'tom'), note(ada)[0]];
out([before, one, all, call(ben), ben.sign.node.dataset.state, seen(ada.sign.renew), seen(ben.sign.renew)]);""")
    before, one, everyone, ben, state, renew, not_yet = got
    assert before == [False, "Not checked"]
    assert one == ["Checked with ben. Not with tom.", ["right", "Checked"], ["not-checked", "Not checked"], True,
                   "read"]
    assert re.fullmatch(r"Checked at .+\. You heard everyone's number\.", everyone[0])
    assert everyone[1:] == ["checked", ["right", "Checked"], ""]
    # What ada heard says nothing about what ben heard.
    assert [ben, state] == ["Not checked", "not-checked"] and [renew, not_yet] == [True, False]


def test_six_people_check_a_call():
    got = run("""
const who = ['ada', 'ben', 'tom', 'kim', 'lea', 'max'];
const all = await join(...who);
await check(all[5]);
for (const a of all) for (const b of who) if (b !== a.who) await press(a, b, 'same');
const shown = all.map((a) => who.map((w) => (w === a.who ? numbers(a)[0] : numbers(a, w)[1])).join());
out([all.map((a) => a.sign.node.dataset.state), new Set(shown).size, new Set(shown[0].split(',')).size]);""")
    assert got == [["checked"] * 6, 1, 6]


def test_a_call_of_more_than_six_says_that_it_is_too_large_to_check():
    """Six are the most that a direct call takes: here the sign is told of a seventh, as in a call through a media
    server."""
    got = run("""
const [ada] = await join('ada', 'ben', 'tom', 'kim', 'lea', 'max');
const { people } = ada.sign;
const eva = { person: 'eva-id', shown: 'eva', name: 'e'.repeat(64) };
const says = (list, connected = true) => {
    ada.sign.stands(ada.mesh.each.concat(list.includes(eva) ? [{ ...eva, connected, flows: true }] : []));
    ada.sign.listed(list);
    return [text(ada.sign.button), text(ada.sign.left), seen(ada.sign.waits)];
};
const six = says(people);
const seven = [says([...people, eva], false), says([...people, eva])];
const { newest } = ada.sign.rounds;
await ada.sign.begin();
out([six, seven, ada.sign.asking, ada.sign.rounds.newest === newest, says(people)]);""")
    six, large = ["Check this call", "", False], [None, "This call is too large to check.", False]
    assert got == [six, [large, large], False, True, six], got


# ---- coming and going

def test_somebody_joins_and_leaves_after_the_check():
    got = run("""
const times = ['10:01', '10:02', '10:03'];
Date.prototype.toLocaleTimeString = () => times.shift();
const [ada, ben] = await join('ada', 'ben');
await check(ada);
await press(ada, 'ben', 'same');
const checked = call(ada);
const [maria] = await join('maria');
const joined = [call(ada), ada.sign.node.dataset.state, tile(ada, 'ben')[0], tile(ada, 'maria')[1],
    numbers(ada, 'ben')];
vault.leaves(maria);
await vault.quiet();
out([checked, joined, call(ada)]);""")
    # The time is when it became so: again, when the one who was not heard left.
    assert got == ["Checked at 10:01. You heard everyone's number.",
                   ["Not checked with maria.", "not-checked", "right", "Not checked", [None, None]],
                   "Checked at 10:02. You heard everyone's number."]


def test_a_check_after_everyone_heard_has_left_begins_anew():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
await check(ada);
await press(ada, 'ben', 'same');
const checked = ada.sign.node.dataset.state;
vault.leaves(ben);
await vault.quiet();
const alone = ada.sign.boxes.size;
await join('maria', 'tom');
await check(ada);
await press(ada, 'maria', 'same');
out([checked, alone, call(ada)]);""")
    assert got == ["checked", 0, "Checked with maria. Not with tom."]


def test_a_round_told_twice_changes_nothing():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
await check(ada);
const before = [note(ada), numbers(ada, 'ben')];
await ada.sign.hear({ kind: 'round', round: vault.round, from: ben.mesh.tab.name });
await vault.quiet();
ada.sign.stands(ada.mesh.each);
out([before[0][0], JSON.stringify(before) === JSON.stringify([note(ada), numbers(ada, 'ben')])]);""")
    assert got == ["read", True]


def test_the_last_one_not_heard_leaves():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
await check(ada);
await press(ada, 'ben', 'same');
vault.leaves(tom);
await vault.quiet();
out([ada.sign.node.dataset.state, call(ada)]);""")
    assert got[0] == "checked" and got[1].startswith("Checked at ")


def test_somebody_comes_back_from_another_window():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
await vault.tab('tom');
await vault.quiet();
const nobody_checked_yet = lines(ada);
await check(ada);
for (const w of ['ben', 'tom']) await press(ada, w, 'same');
const green = ada.sign.node.dataset.state;
await vault.tab('ben');
await vault.quiet();
const back = [lines(ada), tile(ada, 'ben'), tile(ada, 'tom')[0], call(ada), ada.sign.node.dataset.state];
await check(ada);
await press(ada, 'ben', 'same');
out([nobody_checked_yet, green, back, lines(ada), ada.sign.node.dataset.state]);""")
    assert got == [[], "checked", [["ben joined again from another window. Not checked."],
                                   ["not-checked", "Not checked"], "right", "Not checked with ben.", "not-checked"],
                   [], "checked"]


def test_the_check_waits_for_every_connection_and_says_who_is_missing():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
vault.change = (tab, ev) => (ev.signal ? null : ev);
const [tom] = await join('tom');
const before = [ada.sign.button.disabled, text(ada.sign.waits)];
await ada.sign.begin();
const { round } = vault;
vault.change = (tab, ev) => ev;
await rest(HOLD);
ada.mesh.tryAgain(tom.id);
await until(() => ada.to('tom') && ada.to('tom').connected);
await vault.quiet();
out([before, round, ada.sign.button.disabled, text(ada.sign.waits)]);""")
    assert got == [[True, "Not connected to tom yet."], 0, False, None]


# ---- a number that is different

def test_the_second_different_turns_the_tile_and_the_call_red_for_good():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
await check(ada);
await press(ada, 'tom', 'same');
await press(ada, 'ben', 'different');
const first = [tile(ada, 'ben'), ada.sign.node.dataset.state, lines(ada), box(ada, 'ben').different.disabled,
    seen(ada.sign.renew), lines(tom)];
await rest(HOLD);
await press(ada, 'ben', 'different');
const second = [tile(ada, 'ben'), call(ada), ada.sign.node.dataset.state, lines(ada), seen(ada.sign.sign)];
await check(ben);                                    // another round, and this time it is the same
await click(ada.sign.renew);
await rest(HOLD);
await press(ada, 'ben', 'same');
const later = [tile(ada, 'ben')[0], ada.sign.node.dataset.state, vault.round];
vault.leaves(ben);
await vault.quiet();
const gone = [ada.sign.node.dataset.state, lines(ada), seen(ada.sign.sign)];
out([first, second, later, gone, tom.sign.node.dataset.state]);""")
    first, second, later, gone, tom = got
    assert first == [["again", "Ask ben to read it again. Still different?"], "not-checked", [], True, False, []]
    assert second == [["wrong", LISTENING], LISTENING, "wrong", [EARLIER], False]
    assert later == ["wrong", "wrong", 2]
    # The one who was caught does not take the warning along, and it is not called encrypted between them again.
    assert gone == ["checked", [EARLIER], False]
    assert tom == "not-checked"


def test_the_same_after_the_first_different():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
await check(ada);
await press(ada, 'ben', 'different');
await rest(HOLD);
await press(ada, 'ben', 'same');
out([tile(ada, 'ben')[0], ada.sign.node.dataset.state, lines(ada), lines(ben)]);""")
    assert got == ["right", "checked", [], []]


def test_two_quick_presses_are_one():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
await check(ada);
const { different } = box(ada, 'ben');
different.click();
different.click();
await vault.quiet();
different.click();                                   // through a button that is not there for a press
await vault.quiet();
out([tile(ada, 'ben')[0], ada.sign.node.dataset.state]);""")
    assert got == ["again", "not-checked"]


def test_no_new_numbers_while_one_is_to_be_read_again():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
await check(ada);
const first = numbers(ada, 'ben');
await press(ada, 'tom', 'same');
await press(ada, 'ben', 'different');
const offered = seen(ada.sign.renew);
await click(ada.sign.hide);
const hidden = [numbers(ada, 'ben'), seen(ada.sign.button)];
await check(ada);                                    // it only opens the numbers again
const again = [numbers(ada, 'ben').join() === first.join(), vault.round];
for (const w of ['ada', 'tom']) await press(ben, w, 'same');
await click(ben.sign.renew);                         // but somebody else can ask for new ones
out([offered, hidden, again, vault.round, note(ada), numbers(ada, 'ben').join() === first.join(), note(ben)[0]]);""")
    assert got == [False, [[None, None], True], [True, 1], 2,
                   ["new", "The numbers are new. Ask ben to read again from the start."], False, "read"]


def test_a_press_for_a_number_that_has_just_changed_does_not_count():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
await check(ada);
await press(ben, 'ada', 'same');
await click(ben.sign.renew);
const held = [box(ada, 'ben').same.disabled, box(ada, 'ben').different.disabled];
box(ada, 'ben').same.click();
await vault.quiet();
const now = ada.sign.node.dataset.state;
await rest(HOLD);
out([held, now, vault.round, box(ada, 'ben').same.disabled, await press(ada, 'ben', 'same'),
     ada.sign.node.dataset.state]);""")
    assert got == [[True, True], "not-checked", 2, False, True, "checked"]


def test_what_others_pressed_is_said_as_theirs():
    got = run("""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
await check(tom);
for (let i = 0; i < 2; i += 1) { await press(ada, 'ben', 'different'); await rest(HOLD); }
const said = [lines(tom), lines(ben), tom.sign.node.dataset.state, tile(tom, 'ben')[0]];
await press(tom, 'ben', 'same');
await press(tom, 'ada', 'same');
const green = tom.sign.node.dataset.state;
// What the vault makes up of somebody who is not there, or of this person, is not shown.
const round = vault.round;
const [a, b, t] = [ada, ben, tom].map((x) => x.mesh.tab.name);
for (const [from, name] of [['x', b], [a, 'x'], [t, a], [a, a]]) {
    await tom.sign.hear({ kind: 'different', round, from, name });
}
await tom.sign.hear({ kind: 'different', round: round + 1, from: b, name: a });
const kept = [lines(tom), tom.sign.theirWords.size];
// With new numbers it is no longer about what is on the screen. "Same" for somebody who was wrong is told to nobody.
await click(tom.sign.renew);
await rest(HOLD);
const fresh = lines(tom);
const heard = await press(ada, 'ben', 'same');
await rest(HOLD);
out([said, green, kept, fresh, heard, lines(tom), lines(ben), tile(ada, 'ben')[0]]);""")
    said = "ada says that ben's number is different."
    assert got == [[[said], ["ada says that your number is different."], "not-checked", "not-checked"], "checked",
                   [[said], 1], [], True, [], [], "wrong"]


def test_a_round_is_over_the_list_with_the_changes_on_their_way():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const both = ada.sign.people;
ada.sign.people = both.filter((one) => one.person === ada.id);          // ben's coming is still being taken in
await click(ben.sign.button);
await until(() => ada.sign.rounds.view && ada.sign.rounds.view.is === 'numbers', 2000);
out([both.length, ada.sign.rounds.view.people.length, ada.sign.rounds.view.is]);""")
    assert got == [2, 2, "numbers"]


# ---- a round that gives no numbers

def test_a_page_that_does_not_take_part_is_named():
    got = run("""
const [ada, ben, maria] = await join('ada', 'ben', 'maria');
vault.change = (tab, ev) => (ev.call_event === 'check' && ev.about_keys.from === maria.mesh.tab.name ? null : ev);
await click(ada.sign.button);
const waiting = [note(ada), ada.sign.node.dataset.check, numbers(ada, 'ben')];
await until(() => note(ada)[0] === 'no-answer');
const failed = [note(ada), numbers(ada, 'ben', 'maria'), ada.sign.node.dataset.state, seen(ada.sign.hide)];
await click(ada.sign.hide);
out([waiting, failed, note(ada), seen(ada.sign.button)]);""")
    assert got == [[["waiting", "Waiting for everyone's page."], "waiting", [None, None]],
                   [["no-answer", "maria's page did not take part, so nothing was checked."], [None, None, None],
                    "not-checked", True], ["", ""], True]


def test_two_pages_that_do_not_take_part_are_named():
    got = run("""
const [ada, ben, maria] = await join('ada', 'ben', 'maria');
vault.change = (tab, ev) => (ev.call_event === 'check' && tab === ada && ev.about_keys.kind !== 'round'
    ? null : ev);
await click(ben.sign.button);
await until(() => note(ada)[0] === 'no-answer');
out(note(ada));""")
    assert got == ["no-answer", "ben's and maria's pages did not take part, so nothing was checked."]


@pytest.mark.parametrize("change", ["value", "promise"])
def test_a_page_that_sends_something_else_is_named(change):
    got = run(f"""
const [ada, ben, tom] = await join('ada', 'ben', 'tom');
const other = (text) => (text[0] === 'A' ? 'B' : 'A') + text.slice(1);
vault.change = (tab, ev) => {{
    const told = ev.about_keys || {{}};
    const bens = tab === ada && told.kind === '{change}' && told.from === ben.mesh.tab.name;
    if (bens) told.{change} = other(told.{change});
    return ev;
}};
await click(tom.sign.button);
out([note(ada), numbers(ada, 'ben', 'tom'), ada.sign.node.dataset.state]);""")
    assert got == [["did-not-fit", "What ben's page sent did not fit, so nothing was checked."], [None] * 3,
                   "not-checked"]


def test_a_vault_that_gives_one_page_another_key_is_found_by_the_check():
    """Tom's page is told a made-up key for ada, name and all. It takes nothing from the real ada, and shows no number.
    (Her connection to him does not come to be either; here the check is begun all the same.)"""
    got = run("""
const other = await CallKeys.join(window.CallPrimitives, vault.id);
const put = (told, was) => {
    if (!told) return;
    [...(told.people || []), ...(told.joined || [])].forEach((p) => { if (p[2] === was.name) p[2] = other.name; });
    if (told.keys[was.name]) { delete told.keys[was.name]; told.keys[other.name] = other.publicKey; }
};
const [ada, ben] = await join('ada', 'ben');
vault.change = (tab, ev) => { if (tab.who === 'tom') put(ev.whole, ada.mesh.tab); return ev; };
const [tom] = await join('tom');
const connected = ada.each().tom.connected;
ada.sign.missing = () => [];
await ada.sign.begin();
await until(() => note(ada)[0] === 'no-answer' && note(tom)[0] === 'no-answer');
out([connected, note(ada)[1], numbers(ada, 'ben', 'tom'), note(tom)[1], numbers(tom, 'ada', 'ben')]);""")
    assert got == [False, "tom's page did not take part, so nothing was checked.", [None] * 3,
                   "ada's page did not take part, so nothing was checked.", [None] * 3]


def test_somebody_who_comes_during_a_round_breaks_it_off_and_it_does_not_count():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
for (let n = 0; n < 4; n += 1) {
    vault.change = (tab, ev) => (ev.call_event === 'check' && ev.about_keys.kind === 'value' ? null : ev);
    if (!await click(ada.sign.hide.hidden ? ada.sign.button : ada.sign.hide)) throw new Error('no button');
    if (seen(ada.sign.button)) await click(ada.sign.button);
    await vault.tab('ben');
    await vault.quiet();
}
out([note(ada), ada.sign.node.dataset.state, vault.round, lines(ada)]);""")
    assert got == [["changed", "Somebody came or left during the check, so nothing was checked."], "not-checked", 4,
                   ["ben joined again from another window. Not checked."]]


def test_three_rounds_that_do_not_finish_are_said_out_loud():
    got = run("""
fast(100);
const [ada, ben] = await join('ada', 'ben');
vault.change = (tab, ev) => (ev.call_event === 'check' && ev.about_keys.kind === 'value' ? null : ev);
const said = [];
for (let n = 0; n < 3; n += 1) {
    if (seen(ada.sign.hide)) await click(ada.sign.hide);
    await click(ada.sign.button);
    await until(() => note(ada)[0] === 'no-answer');
    said.push([ada.sign.node.dataset.state, call(ada)]);
}
out([vault.round, ...said]);""")
    assert got == [3, *[["not-checked", "Not checked"]] * 2,
                   ["unfinished", "The check does not finish. Treat this call as not private."]]


def test_a_check_the_vault_does_not_begin():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const { post } = ada.sign;
ada.sign.post = async () => { throw new Error('no network'); };
await click(ada.sign.button);
const none = note(ada);
await click(ada.sign.hide);
ada.sign.post = async () => { throw Object.assign(new Error('Enough checks.'), { status: 429 }); };
await click(ada.sign.button);
const over = note(ada);
await click(ada.sign.hide);
ada.sign.post = async () => ({ round: 1 });            // begun, says the vault, but no word of it comes
await click(ada.sign.button);
const waits = note(ada)[0];
await until(() => note(ada)[0] !== 'waiting');
out([none, over, waits, note(ada), vault.round]);""")
    none = ["no-answer", "The check did not begin, so nothing was checked."]
    assert got == [none, ["over", "Enough checks."], "waiting", none, 0]


def test_the_last_checks_of_a_call_are_counted_down():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const { checks } = ada.mesh.tab;
const left = [];
for (const rounds of [24, 25, 29, 30]) {
    checks.rounds = rounds;
    ada.sign.draw();
    left.push([ada.sign.left.textContent, ada.sign.button.disabled]);
}
out(left);""")
    assert got == [["", False], ["You can check this call 5 more times.", False],
                   ["You can check this call 1 more time.", False], ["This call cannot be checked any more.", True]]


def test_after_the_call_nothing_is_shown_or_sent_any_more():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
await check(ada);
const sent = [];
ada.sign.post = async (step) => { sent.push(step); };
ada.sign.close();
const before = ada.sign.node.textContent;
await ada.sign.hear({ kind: 'round', round: 9 });
ada.sign.listed([]);
ada.sign.stands([]);
box(ada, 'ben').same.click();
await rest(50);
out([sent, before === ada.sign.node.textContent, ada.sign.rounds.newest]);""")
    assert got == [[], True, 1]


# ---- the words for the rest

def test_what_a_tile_says_of_the_connection_to_somebody():
    got = run("""
const [ada, ben] = await join('ada', 'ben');
const el = () => document.createElement('div');
const says = (one, silent) => {
    const t = { tile: el(), weak: el(), note: el() };
    t.note.appendChild(el());
    t.weak.hidden = !silent;                            // as group_calls.js leaves them for somebody connected
    t.weak.textContent = silent ? 'No sound comes' : 'Connecting';
    t.note.hidden = true;
    ada.sign.dress(t, { person: ben.id, shown: 'ben', name: ben.mesh.tab.name, wrong: null, ...one });
    return [text(t.weak), text(t.note), t.tile.dataset.wrong, t.tile.querySelectorAll('.group-call-check').length];
};
out([says({}), says({}, true), says({ wrong: 'cannot-hear' }), says({ wrong: 'cannot-hear' }, true),
    says({ wrong: 'no-keys' }), says({ wrong: 'changed' })]);""")
    assert got == [[None, None, "", 1], ["No sound comes", None, "", 1],
                   ["Can't hear ben yet", None, "cannot-hear", 1], ["Can't hear ben yet", None, "cannot-hear", 1],
                   [None, "ben's page sent no keys. Ask them to reload it, then try again.", "no-keys", 1],
                   [None, "The connection to ben was changed on the way. Try again.", "changed", 1]]


def test_somebody_without_a_connection_is_shown_too():
    got = run("""
const peer = { connected: true };
const each = new Map([['a', { peer, late: false }],
    ['b', { peer: null, late: true }], ['c', { peer: null, late: false }]]);
const shown = window.GroupCallSign.shownAs(each);
out([shown.get('a') === peer, ...['b', 'c'].map((p) => {
    const one = shown.get(p);
    return [one.unreachable, one.connected, one.stream, one.state.screen];
})]);""")
    assert got == [True, [True, False, None, False], [False, False, None, False]]


def test_why_a_call_ended_on_this_device():
    got = run("""
const cards = ['list', 'vault', 'worker', 'alarm'].map((why) => {
    let again = 0;
    const node = window.GroupCallSign.ended(why, () => { again += 1; });
    document.body.appendChild(node);
    const texts = [node.querySelector('.call-ended').dataset.why,
        node.querySelector('#group-call-ended-why').textContent];
    const button = node.querySelector('#group-call-ended-again');
    (button || node.querySelector('#group-call-ended-close')).click();
    return [...texts, !!button, again, document.body.contains(node)];
});
out([cards, ['cannot-hear', 'no-keys', 'changed', null].map((why) => window.GroupCallSign.trouble(why, 'ada'))]);""")
    assert got == [[
        ["list", "The list of people in this call does not add up. Nobody hears you. Leave this call and do not use it "
                 "for anything private.", False, 0, False],
        ["vault", "No contact with the vault. Nobody hears you. Join again when it is back.", True, 1, False],
        ["worker", "The call stopped on this device. Join again.", True, 1, False],
        ["alarm", "The call ended: something could have left this device without encryption. Join again.", True, 1,
         False]],
        ["Can't hear ada yet", "ada's page sent no keys. Ask them to reload it, then try again.",
         "The connection to ada was changed on the way. Try again.", ""]]
