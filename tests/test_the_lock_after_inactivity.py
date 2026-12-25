"""When the encryption key locks after inactivity: what counts as somebody being there, and what does not.

The page's own script under Node (tests/js/whole_page.js), on a clock the test moves. What the lock takes from the
page is tests/test_ui_the_lock_hides_what_it_locked.py.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent

PAGE = r"""
const assert = require('assert');
const at = require('path').resolve;
require(at('tests/js/whole_page.js')).load();
let now = 1e12, serial = 0;
const timers = new Map();
Date.now = () => now;
global.setTimeout = (fn, ms) => { serial += 1; timers.set(serial, { at: now + ms, fn }); return serial; };
global.clearTimeout = (id) => { timers.delete(id); };
const heard = {};
document.addEventListener = (type, fn, how) => { heard[type] = { fn, how }; };
const pass = (s) => {
    now += s * 1000;
    for (const [id, t] of [...timers]) if (t.at <= now && timers.delete(id)) t.fn();
};
const does = (type, more) => heard[type].fn({ type, ...more });
const isOpen = () => zkKeyUnlocked();
zkState.privateKey = {}; setZkIdleLockMinutes(1);
"""


def _page(body):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PAGE + body + "process.exit(0);", capture_output=True, text=True, encoding="utf-8",
                          timeout=60, cwd=ROOT)
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("what", ["mousedown", "keydown", "wheel", "touchstart", "touchmove", "timeupdate"])
def test_whoever_does_something_keeps_the_key(what):
    _page(f"const what = '{what}';" + r"""
for (let i = 0; i < 5; i += 1) { pass(50); assert.ok(isOpen(), 'locked under the hands of somebody'); does(what); }
pass(59); assert.ok(isOpen());
pass(1); assert.ok(!isOpen(), 'a whole minute with nobody, and still open');
// Any part of the page: a list of its own that is scrolled, or a player, tells nobody outside it.
assert.deepEqual(heard[what].how, { passive: true, capture: true });
""")


def test_a_pointer_that_lies_still_is_nobody():
    """A browser tells of the pointer also when the page changes under it."""
    _page(r"""
does('mousemove', { screenX: 10, screenY: 10 });
pass(50); does('mousemove', { screenX: 11, screenY: 10 }); pass(50); assert.ok(isOpen());
does('mousemove', { screenX: 11, screenY: 10 }); pass(10); assert.ok(!isOpen());
""")


def test_what_moves_by_itself_is_nobody():
    _page("assert.ok(!('scroll' in heard));")


def test_a_computer_that_slept_wakes_locked():
    """Its timers did not run meanwhile, and the first thing whoever wakes it does would have started a new minute."""
    _page(r"""
now += 3600 * 1000; does('mousemove', { screenX: 1, screenY: 2 }); assert.ok(!isOpen());
// Its clock was set back a day: the key does not stay open for one.
zkState.privateKey = {}; zkResetIdleLock(); now -= 86400 * 1000;
for (const t of timers.values()) t.at -= 86400 * 1000;
pass(60); pass(60); assert.ok(!isOpen());
""")


def test_nothing_is_counted_without_a_key_or_without_the_rule():
    _page(r"""
setZkIdleLockMinutes(0); pass(3600); assert.ok(isOpen());
does('keydown'); assert.ok(isOpen()); assert.equal(timers.size, 0);
setZkIdleLockMinutes(1); zkLockAllVaults(); does('keydown'); assert.ok(!isOpen());
""")
