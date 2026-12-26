"""The entries of the account menu that an answer decides (static/js/account-menu.js: show, hold): the SHIPPED file run
under Node, with a menu of four entries, two of them the person's or not by an answer. While the menu is open every
entry keeps the row it had when the menu was opened; the browser's side of it is
tests/test_ui_account_menu_stands_still.py.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
SCRIPTS = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "static" / "js").glob("*.js")}

pytestmark = pytest.mark.unit

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const fs = require('fs'), vm = require('vm');
let watch = null, now = 1000;
global.MutationObserver = class { constructor(cb) { watch = cb; } observe() {} };
global.performance = { now: () => now };
const put = (tag, id, into, cls) => { const n = document.createElement(tag); n.id = id; if (cls) n.className = cls;
                                      into.appendChild(n); return n; };
const menu = put('div', 'm', document.body, 'profile-menu');
const button = put('button', 'profile-btn', menu);
put('button', 'appearance-btn', menu);
put('div', 'appearance-panel', menu).hidden = true;
const ENTRIES = ['settings-btn', 'contacts-btn', 'my-photo-btn', 'logout-btn'];
ENTRIES.forEach((id) => {
    const n = put('button', id, menu, 'profile-dropdown-item');
    if (id === 'contacts-btn' || id === 'my-photo-btn') { n.hidden = true; n.setAttribute('hidden', ''); }
});
vm.runInThisContext(fs.readFileSync('static/js/account-menu.js', 'utf8'), { filename: 'account-menu.js' });
const M = window.AccountMenu;
const at = (id) => document.getElementById(id);
const open = () => { menu.classList.add('active'); watch(); };
const close = () => { menu.classList.remove('active'); watch(); };
// Each row one can count, from the top: the entry's name, or what stands in its place.
const rows = () => ENTRIES.filter((id) => !at(id).hidden)
    .map((id) => (at(id).getAttribute('data-row') || id.replace('-btn', '')));
const seen = [];
const look = () => seen.push(rows().join(' '));
"""


def _node(body: str):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    done = subprocess.run([node, "-"], input=PRELUDE + body + "\nconsole.log(JSON.stringify(seen));", cwd=ROOT,
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_an_answer_that_comes_while_the_menu_is_open_fills_the_row_that_was_kept_for_it():
    assert _node("""
M.hold(); look(); open(); look();
M.show('my-photo-btn', true); look(); M.show('contacts-btn', true); look(); close(); look();
""") == ["settings logout", "settings waits waits logout", "settings waits my-photo logout",
         "settings contacts my-photo logout", "settings contacts my-photo logout"]


def test_a_no_leaves_the_row_empty_until_the_menu_closes():
    assert _node("""
M.hold(); open(); M.show('contacts-btn', false); look(); M.show('my-photo-btn', false); look(); close(); look();
open(); look();
""") == ["settings gap waits logout", "settings gap gap logout", "settings logout", "settings logout"]


def test_an_entry_that_goes_while_the_menu_is_open_leaves_its_row():
    assert _node("""
M.hold(); M.show('contacts-btn', true); M.show('my-photo-btn', true); open(); look();
at('contacts-btn').focus(); M.show('contacts-btn', false); look(); seen.push(document.activeElement === button);
M.show('contacts-btn', true); look(); M.show('contacts-btn', false); close(); look();
""") == ["settings contacts my-photo logout", "settings gap my-photo logout", True,
         "settings contacts my-photo logout", "settings my-photo logout"]


def test_an_entry_that_comes_to_a_menu_without_a_row_for_it_waits_until_it_closes():
    assert _node("""
M.hold(); M.show('contacts-btn', false); M.show('my-photo-btn', true); open(); look();
M.show('contacts-btn', true); look(); close(); look();
""") == ["settings my-photo logout", "settings my-photo logout", "settings contacts my-photo logout"]


def test_an_answer_that_never_comes_leaves_no_empty_row_for_the_rest_of_the_day():
    assert _node("""
M.hold(); now += 19000; open(); look(); close(); now += 2000; open(); look();
M.show('contacts-btn', true); look(); close(); look();
""") == ["settings waits waits logout", "settings logout", "settings logout", "settings contacts logout"]


def test_the_next_person_to_sign_in_starts_with_nothing_decided():
    assert _node("""
M.hold(); M.show('contacts-btn', true); M.show('my-photo-btn', true); now += 60000; M.hold(); look(); open(); look();
""") == ["settings logout", "settings waits waits logout"]


def test_no_other_script_shows_or_hides_such_an_entry_itself():
    """Every entry the page is delivered without comes and goes through the menu, or it would move the others."""
    late = re.findall(r'class="profile-dropdown-item" id="([a-z-]+)"[^>]* hidden', INDEX)
    assert {"my-plan-btn", "contacts-btn", "my-photo-btn", "push-notices-btn", "welcome-tour-btn"} <= set(late)
    for name, code in SCRIPTS.items():
        for entry in late:
            by_hand = re.findall(rf"getElementById\('{entry}'\)(?:\.hidden\s*=|;[^\n]*\n[^\n]*\.hidden\s*=)", code)
            assert not by_hand, f"{name} shows {entry} by itself: {by_hand}"
    shown = "".join(SCRIPTS.values())
    for entry in ("my-photo-btn", "push-notices-btn", "welcome-tour-btn"):
        assert f"AccountMenu.show('{entry}'" in shown, entry
