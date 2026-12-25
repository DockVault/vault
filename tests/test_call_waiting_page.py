"""What a person sees between pressing Start or Join and being in an encrypted group call (static/js/call_waiting.js and
static/js/group_calls.js), in Node over a pretended vault.

- From the press they see their own picture, with their microphone and camera to turn off, and one line that says how it
  goes; the call itself comes once they hear somebody, or need not wait for anybody.
- Outside a call through a media server the page says that it is ready only once its way there stands; what comes to
  nothing closes the microphone and says why.
- Somebody new has a tile once they are heard, or after three seconds; until then a quiet line says that they come.

The vault's side: tests/test_call_waiting_room.py. In real browsers: tests/test_ui_call_waiting_room.py.
"""
import pytest

from test_group_call_page import run

pytestmark = pytest.mark.unit

# The view, and how far its step has come: its own clock is this test's.
VIEW = r"""
const { line } = window.CallWaiting;
"""

# A call through a media server: ``room`` is how this page's way there stands, ``them`` the others by who they are.
SERVER = r"""
const them = {};
const nameOf = (who) => { const p = vault.places.find((one) => one.who === who); return p && p.mesh.tab.name; };
const whose = (name) => (vault.places.find((one) => one.mesh.tab.name === name) || {}).who;
const heard = (who, more) => { them[who] = { state: { mic: true, cam: false, screen: false }, stream: new MediaStream(),
    shows: {}, late: 0, ...more }; };
let room = null;
const rooms = [];
MediaRoom.Room = class {
    constructor(on) {
        Object.assign(this, { on, state: 'enters', ready: false, holds: false, lost: false, goneAt: -Infinity,
            out: new Map(), paused: false, unsent: false, deafening: false,
            secret: { without: 0, standing() {} }, entered: 0, lists: [] });
        room = this;
        rooms.push(this);
    }
    enters() { this.entered += 1; }
    async listed(change) { if (!this.entered) this.enters(); this.lists.push(change.people.length); }
    of(name) { return them[whose(name)]; }
    has(name) { return !!them[whose(name)]; }
    sends() {}
    close() { this.closed = true; }
    stands(more) { Object.assign(this, more); this.on.changed(); }
};
vault.path = 'server';
const view = () => id('group-call-waiting');
const said = () => view().querySelector('.call-waiting-line').textContent;
const shown = (what) => !view().querySelector(what).hidden;
const press = (label) => {
    view().querySelectorAll('button').find((b) => [b.title, b.textContent].includes(label)).click();
};
const offers = () => view().querySelector('.call-waiting-offers').querySelectorAll('button').filter((b) => !b.hidden)
    .map((b) => b.textContent);
const inCall = () => !view() && !id('group-call-root').hidden;
const ended = () => { const card = id('group-call-ended'); return card && [
    card.querySelector('.call-ended-title').textContent, id('group-call-ended-why').textContent,
    card.querySelectorAll('button').map((b) => b.textContent)]; };
"""


def test_what_the_line_says_at_each_step_and_when():
    got = run(VIEW + """
const at = (step, ms, inside, names) => {
    const l = line(step, ms, inside, names || []);
    return [l.text, l.again, l.without];
};
out([at('begins', 0, 0), at('begins', 60000, 2), at('asks', 4900, 1), at('asks', 5000, 1),
     at('connects', 7900, 1), at('connects', 8000, 1), at('connects', 20000, 1),
     at('secret', 9900, 1), at('secret', 10000, 1), at('secret', 20000, 1), at('sound', 60000, 1),
     at('people', 7900, 1, ['ann']), at('people', 8000, 1, ['ann']), at('people', 8000, 3, ['ann', 'tom', 'lea'])]);""")
    soon = ["Joining. You come in as soon as you can hear the others.", False, None]
    slow = "Connecting takes longer than usual. Your network may be blocking calls."
    blocked = "This network does not let the call through. Try another network, or tell your administrator."
    secret = "The call's encryption is not ready yet."
    assert got == [
        ["Starting the call.", False, None], soon, soon,
        ["Your browser asks for the microphone. Allow it to go on.", False, None],
        soon, [slow, False, None], [blocked, True, None], soon, [secret, False, None], [secret, True, None], soon,
        soon, ["ann cannot be reached yet.", False, "ann"], ["ann, tom and lea cannot be reached yet.", False, "them"]]


def test_whoever_goes_on_waiting_is_told_what_is_wrong_at_the_next_step():
    got = run(VIEW + """
const nothing = () => {};
const view = new window.CallWaiting.View({ title: 'talk', initials: 'Y', mute: nothing, camera: nothing, leave: nothing,
    again: nothing, goIn: nothing });
const lines = [];
const after = (ms) => { view.since = performance.now() - ms; view.draw(); lines.push(view.line.textContent); };
view.people(['ann']);
view.to('people', ['ann']);
after(9000);
view.keep.click();
after(9000);
view.to('connects');
after(9000);
out(lines);""")
    assert got == ["ann cannot be reached yet.", "Joining. You come in as soon as you can hear the others.",
                   "Connecting takes longer than usual. Your network may be blocking calls."]


def test_from_the_press_a_person_sees_themselves_and_the_vault_hears_ready_only_when_the_way_stands():
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
let pressed = null;
const media = navigator.mediaDevices.getUserMedia;
navigator.mediaDevices.getUserMedia = async (what) => {
    pressed = [said(), view().querySelectorAll('.call-btn').map((b) => [b.title, !!b.disabled, !!b.hidden]),
        view().querySelector('.call-waiting-who').textContent];
    return media(what);
};
await ada.joins('video');
await until(() => room);
await rest(80);
const outside = [asked(ada, 'enter'), said(), ada.call.stage, vault.places.length, room.entered,
    ada.asked.find(([what]) => what === 'join')[1].waits,
    view().querySelectorAll('.call-btn').map((b) => [b.title, !!b.disabled, !!b.hidden]), shown('.call-waiting-video'),
    view().querySelector('.call-waiting-video').muted];
room.stands({ state: 'on' });
await rest(60);
const notYet = asked(ada, 'enter');
room.stands({ ready: true });
await until(() => vault.places.length === 2);
await until(() => ada.call.stage);
await rest(150);
const secret = [asked(ada, 'enter'), !!view(), id('group-call-root').hidden, rooms.length, room.entered];
room.stands({ holds: true });
await rest(150);
const silent = !!view();
heard('ben');
room.stands({});
await rest(150);
const connected = !!view();
heard('ben', { shows: { audio: 'microphone' } });
room.stands({});
out([pressed, outside, notYet, secret, silent, connected, await until(inCall), !!ada.tile('ben'),
     document.activeElement === ada.call.leaveBtn, ada.toasts]);""")
    off = [["Mute", True, False], ["Turn the camera on", True, False], ["Leave", False, False]]
    on = [["Mute", False, False], ["Turn the camera off", False, False], ["Leave", False, False]]
    joining = "Joining. You come in as soon as you can hear the others."
    assert got == [[joining, off, "In the call: ben"], [0, joining, None, 1, 1, True, on, True, True], 0,
                   [1, True, True, 1, 1], True, True, True, True, True, []]


def test_it_does_not_wait_for_a_voice_when_everybody_is_muted():
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
heard('ben', { state: { mic: false, cam: false, screen: false } });
await ada.joins();
await until(() => room);
const since = performance.now();
room.stands({ state: 'on', ready: true, holds: true });
out([await until(inCall), performance.now() - since < 1500]);""")
    assert got == [True, True]


def test_after_three_seconds_with_the_secret_it_goes_in_without_a_voice_and_without_a_secret_it_never_does():
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
heard('ben');
await ada.joins();
await until(() => room);
fast(50);
room.stands({ state: 'on', ready: true });
await until(() => ada.call.stage && said().includes('encryption is not ready'), 1000);
const secret = [said(), offers()];
await until(() => offers().length, 1000);
const later = offers();
room.stands({ holds: true });
const since = performance.now();
const went = await until(inCall, 1000);
out([secret, later, went, performance.now() - since >= 2900]);""")
    assert got == [["The call's encryption is not ready yet.", []], ["Try again"], True, True]


@pytest.mark.parametrize("how, card", [
    ("ada.enters = async () => { throw Object.assign(new Error('This call has ended.'), { status: 409 }); };"
     "room.stands({ state: 'on', ready: true });",
     ["You are not in the call", "This call has ended.", ["Close"]]),
    ("ada.hears({ call_event: 'ended', actor_id: vault.idOf('ben') });",
     ["Group call ended", "This call has ended.", ["Close"]]),
    ("ada.outside = false; ada.hears({ call_event: 'waiting', actor_id: vault.idOf('ben'), waits: true });"
     "ada.call.wait.since = Infinity; fast(50);",                   # and nothing was wrong as far as the page knows
     ["You are not in the call", "Joining took too long. Try again.", ["Join again", "Close"]]),
])
def test_what_comes_to_nothing_closes_the_microphone_and_says_why(how, card):
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
await ada.joins('video');
await until(() => room);
const { local } = ada.call;
""" + how + """
await until(ended, 40000);
out([ended(), local.getTracks().map((t) => t.readyState), !!view(), room.closed, asked(ada, 'leave')]);""")
    assert got == [card, ["ended", "ended"], False, True, 0]


def test_a_way_that_never_stands_is_given_up_before_the_vault_does_and_not_as_a_leave():
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
await ada.joins();
await until(() => room);
fast(100);
const since = performance.now();
const lines = new Set();
await until(() => { if (view()) lines.add(said()); return ended(); }, 3000);
out([[...lines], ended(), Math.round((performance.now() - since) / 1000), asked(ada, 'enter'),
     asked(ada, 'leave')]);""")
    soon = "Joining. You come in as soon as you can hear the others."
    slow = "Connecting takes longer than usual. Your network may be blocking calls."
    blocked = "This network does not let the call through. Try another network, or tell your administrator."
    lines, card, after, enters, leaves = got
    assert lines == [soon, slow, blocked] and card == ["You are not in the call", blocked, ["Join again", "Close"]]
    assert 55 <= after < 60 and (enters, leaves) == (0, 0)


def test_the_vault_out_of_reach_is_asked_again():
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
let tries = 0;
ada.enters = async () => { tries += 1; if (tries < 3) throw new Error('no network'); };
await ada.joins();
await until(() => room);
fast(20);
room.stands({ state: 'on', ready: true });
out([await until(() => vault.places.length === 2), tries, ended()]);""")
    assert got == [True, 3, None]


def test_while_it_waits_the_vault_says_whether_its_place_is_still_there():
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
await ada.joins();
await until(() => room);
await ada.catchesUp();
const waits = [!!view(), ended(), asked(ada, 'leave')];
// An answer from before it was in comes after it was let in, and one of the time between.
ada.enters = async () => { ada.outside = false; await ada.catchesUp(); };
room.stands({ state: 'on', ready: true });
await until(() => ada.call && ada.call.stage);
ada.more = { you_wait: true, people: [] };
await ada.catchesUp();
const late = [!!ada.call, ended()];
out([waits, late, ada.toasts]);""")
    assert got == [[True, None, 0], [True, None], []]


@pytest.mark.parametrize("answer, card", [
    ("ada.outside = false;", ["You are not in the call", "Joining took too long. Try again.", ["Join again", "Close"]]),
    ("ada.more = { state: 'ended' };", ["Group call ended", "This call has ended.", ["Close"]]),
])
def test_a_place_that_is_gone_is_learnt_from_the_answer_to_its_word(answer, card):
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
await ada.joins();
await until(() => room);
""" + answer + """
await ada.catchesUp();
out([ended(), !!view(), room.closed]);""")
    assert got == [card, False, True]


def test_what_was_told_before_it_was_in_is_not_played_after():
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
await ada.joins();
await until(() => room);
ada.hears({ call_event: 'joined', actor_id: vault.idOf('ben'), device: 'the window before' });
room.stands({ state: 'on', ready: true });
await until(() => ada.call.stage);
await vault.quiet();
const [{ device }] = vault.places;
out([device && ada.call.mesh.devices.get(vault.idOf('ben')) === device]);""")
    assert got == [True]


def test_a_message_about_the_secret_waits_for_the_list():
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
await ada.joins();
await until(() => room);
const got = [];
room.secret.secret = (data) => { got.push([data, room.lists.length]); };
ada.call.mesh.about('secret', 'sealed');
const before = got.length;
room.stands({ state: 'on', ready: true });
await until(() => got.length);
ada.call.mesh.about('secret', 'the next');
out([before, got]);""")
    assert got == [0, [["sealed", 1], ["the next", 1]]]


def test_whoever_turned_the_microphone_off_outside_comes_in_muted_and_trying_again_keeps_it():
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
await ada.joins('video');
await until(() => room);
press('Mute');
press('Turn the camera off');
await rest(20);
const off = [view().querySelectorAll('.call-btn').map((b) => b.title), view().querySelector('.group-call-mic').hidden];
fast(50);
await until(() => offers().length);
const first = ada.call;
press('Try again');
fast(1);
await until(() => ada.call && ada.call !== first && rooms.length === 2);
const again = [asked(ada, 'leave'), ada.call.muted, ada.call.camOn, said()];
press('Leave');
await until(() => asked(ada, 'leave') === 2);
out([off, again, [!!view(), ended(), window.GroupCalls._state.call]]);""")
    assert got == [[["Unmute", "Turn the camera on", "Leave"], False],
                   [1, True, False, "Joining. You come in as soon as you can hear the others."], [False, None, None]]


def test_the_call_that_falls_back_to_the_browsers_while_somebody_waits_takes_them_in_that_way():
    got = run(SERVER + """
await vault.somebody('ben');
const ada = await page(vault, 'ada');
ada.waits = true;
await ada.joins();
await until(() => room);
vault.path = 'mesh';
room.on.read();
out([await until(() => vault.places.length === 2 && ada.call.stage && ada.to('ben')), asked(ada, 'enter'), room.closed,
     ada.call.mesh.way]);""")
    assert got == [True, 1, True, None]


# ---- between the browsers

def test_somebody_who_cannot_be_reached_is_said_and_can_be_left_out_or_waited_for():
    got = run(SERVER + """
vault.path = 'mesh';
await vault.somebody('ben');                                    // answers nothing
const ada = await page(vault, 'ada');
await ada.joins();
await vault.quiet();
const first = [said(), offers()];
fast(50);
await until(() => offers().length);
const named = [said(), offers()];
press('Keep waiting');
const kept = [said(), offers()];
fast(1);
view().querySelector('#call-waiting-without').click();
out([first, named, kept, inCall(), !!ada.tile('ben')]);""")
    joining = "Joining. You come in as soon as you can hear the others."
    assert got == [[joining, []], ["ben cannot be reached yet.", ["Go in without ben", "Keep waiting"]], [joining, []],
                   True, True]


def test_between_the_browsers_it_waits_twenty_seconds_at_most():
    got = run(SERVER + """
vault.path = 'mesh';
await vault.somebody('ben');
const ada = await page(vault, 'ada');
await ada.joins();
fast(20);
const since = performance.now();
out([await until(inCall), Math.round((performance.now() - since) / 1000)]);""")
    assert got[0] and 19 <= got[1] <= 24


# ---- in the call

def test_somebody_new_is_a_quiet_line_first_and_has_a_tile_once_they_are_heard():
    got = run(SERVER + """
const ada = await page(vault, 'ada');
await ada.joins();
await until(inCall);
room.stands({ state: 'on', holds: true });
const coming = () => ada.call.comingNode.textContent;
const status = () => ada.call.statusNode.textContent;
await until(() => status() === 'Calling');
const alone = [status(), coming()];
const ben = vault.idOf('ben');
ada.hears({ call_event: 'waiting', actor_id: ben, waits: true });
const waits = coming();
ada.hears({ call_event: 'waiting', actor_id: ben, waits: false });
const gone = coming();
ada.hears({ call_event: 'waiting', actor_id: ben, waits: true });
heard('ben');
await vault.somebody('ben');
await vault.quiet();
const listed = [coming(), !!ada.tile('ben'), ada.call.grid.dataset.count];
heard('ben', { shows: { audio: 'microphone' } });
room.stands({});
const there = [coming(), !!ada.tile('ben'), ada.call.grid.dataset.count];
await until(() => status() !== 'Calling');
heard('tom');
await vault.somebody('tom');
await vault.quiet();
const since = performance.now();
const second = [coming(), !!ada.tile('tom')];
fast(20);
await until(() => ada.tile('tom'));
out([alone, waits, gone, listed, there, status().includes(':'), second, performance.now() - since > 2000,
     coming()]);""")
    assert got == [["Calling", ""], "ben is joining", "", ["ben is joining", False, "1"], ["", True, "2"], True,
                   ["tom is joining", False], True, ""]


def test_who_comes_is_named_once_and_no_more_once_they_were_there():
    got = run(SERVER + """
const ada = await page(vault, 'ada');
ada.more = { started_by: 'somebody else' };
await ada.joins();
await until(inCall);
room.stands({ state: 'on', holds: true });
const coming = () => ada.call.comingNode.textContent;
const ben = vault.idOf('ben');
await rest(150);
const alone = ada.call.statusNode.textContent;
ada.more = { joining: [ben] };
await ada.catchesUp();
const told = coming();
heard('ben');
const place = await vault.somebody('ben');
await vault.quiet();
ada.hears({ call_event: 'waiting', actor_id: ben, waits: true });
const twice = coming();
ada.hears({ call_event: 'joined', actor_id: ben, device: place.device });
heard('ben', { shows: { audio: 'microphone' } });
room.stands({});
const there = coming();
vault.leaves(place);
await until(() => !ada.tile('ben'));
await vault.quiet();
const left = coming();
ada.hears({ call_event: 'waiting', actor_id: ben, waits: true });
ada.more = { joining: [] };
await ada.catchesUp();
out([alone, told, twice, there, left, coming()]);""")
    assert got[0] != "Calling" and got[1:] == ["ben is joining", "ben is joining", "", "", ""], got


def test_a_call_that_is_not_encrypted_is_as_it_was():
    got = run("""
const ada = await page(vault, 'ada');
ada.kind = 'plain';
const media = navigator.mediaDevices.getUserMedia;
let seen = null;
navigator.mediaDevices.getUserMedia = async (what) => { seen = !!id('group-call-waiting'); return media(what); };
await ada.joins();
out([seen, id('group-call-root').hidden, ada.asked.find(([what, body]) => what === 'group-call' && body)[1].waits]);""")
    assert got == [False, False, None]
