'use strict';

// A clock for the tests that run a page of a call in Node. It stands still while anything is being worked on, and then
// goes on to the next thing that waits for a time: how long something took is what the page's own waits come to, on a
// busy computer as on an idle one. Worked on is every promise that goes on by itself, and what the cryptography does
// beside the page.
//
//   fast(10);              every wait and every clock of the page ten times as fast
//   await rest(5);         5 ms, whatever the page's clock does
//   await waits(5);        5 ms on the page's clock
let working = 0;
for (const name of Object.getOwnPropertyNames(SubtleCrypto.prototype)) {
    const does = Object.getOwnPropertyDescriptor(SubtleCrypto.prototype, name).value;
    if (name === 'constructor' || typeof does !== 'function') continue;
    SubtleCrypto.prototype[name] = function counted(...of) {
        const result = does.apply(this, of);
        if (result && typeof result.then === 'function') {
            working += 1;
            const over = () => { working -= 1; };
            result.then(over, over);
        }
        return result;
    };
}
const nextTurn = setImmediate;
const STILL = 3;                        // turns of Node's loop in which nothing is worked on, before the clock goes on
let speed = 1;
let at = 0;                             // the clock, in milliseconds
let quiet = 0;
let going = false;
let count = 0;
const waiting = new Map();              // { due, every, fn } of each timer
function goOn() {
    going = false;
    quiet = working ? 0 : quiet + 1;
    if (quiet >= STILL) {
        let next = null;
        for (const [id, one] of waiting) if (!next || one.due < next[1].due) next = [id, one];
        if (!next) return;
        quiet = 0;
        const [id, one] = next;
        at = Math.max(at, one.due);
        if (one.every === null) waiting.delete(id); else one.due = at + one.every;
        one.fn();
    }
    turns();
}
function turns() {
    if (going || !waiting.size) return;
    going = true;
    nextTurn(goOn);
}
function timer(fn, ms, again) {
    count += 1;
    waiting.set(count, { due: at + Math.max(ms, 0), every: again ? Math.max(ms, 1) : null, fn });
    turns();
    return count;
}
let from = 0;                           // where the page's own clock, which may be faster, was at ``since``
let since = 0;
// Each look at the clock moves it by a thousandth of a millisecond: of two things, one after the other, the later has
// the later time, as on every computer.
const pageNow = () => { at += 0.001; return from + (at - since) * speed; };
Object.defineProperty(globalThis, 'performance', { value: { now: pageNow } });
globalThis.setTimeout = (fn, ms) => timer(fn, (ms || 0) / speed, false);
globalThis.setInterval = (fn, ms) => timer(fn, ms / speed, true);
globalThis.clearTimeout = globalThis.clearInterval = (id) => { waiting.delete(id); };
Date.now = ((began) => () => began + pageNow())(Date.now());
const fast = (times) => { [from, since, speed] = [pageNow(), at, times]; };
const rest = (ms) => new Promise((go) => { timer(go, ms, false); });
const waits = (ms) => new Promise((go) => { setTimeout(go, ms); });    // on the page's clock

module.exports = { fast, rest, waits };
