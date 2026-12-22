"""Settings a temporary administrator only reads (the catalogue's ``kept``, app/core/run_admins.py may_set), as the
pages show them: static/js/settings-levels.js in Node on tests/js/mini_dom.js. Each is marked Read only and its fields
are off, and the page says why once, above them, while one of them shows. Its buttons and dialogs stay, since some open
what there is to read (an email template's wording); the server refuses a change all the same."""
import json

import pytest

from app.core import run_admins
from test_locked_settings_pages_ui import LEVELS, LEVELS_DOM, _node

pytestmark = pytest.mark.unit

PAGE = r"""
const make = (tag, id, parent) => { const n = document.createElement(tag); if (id) n.id = id;
    (parent || document.body).appendChild(n); return n; };
const section = make('section', 'settings-section');
const page = make('div', 'settings-tab-accounts', section); page.className = 'settings-tab-content';
const item = (key) => { const n = make('div', '', page); n.dataset.setting = key; n.className = 'form-group';
    const t = make('label', '', n); t.textContent = key; return n; };
const signIn = item('password_reset_enabled'); make('input', 'reset-on', signIn); make('button', 'open-it', signIn);
const own = make('input', 'was-off', signIn); own.disabled = true;
const advanced = item('login_identifier'); make('select', 'login-with', advanced);
const looks = item('directory_discovery'); make('input', 'discovery', looks);
const dialog = make('div', 'dialog', signIn); dialog.className = 'modal'; make('textarea', 'wording', dialog);
const entry = (key, level, kept) => ({ key, page: 'accounts', level, since: '0.1.0', new: false, locked: false,
    ...(kept ? { kept } : {}) });
const seen = () => ({
    off: ['reset-on', 'open-it', 'was-off', 'login-with', 'discovery', 'wording'].filter((id) => byId(id).disabled),
    marked: [signIn, advanced, looks].map((n) => n.querySelectorAll('.setting-chip').map((c) => c.textContent)),
    told: [signIn, looks].map((n) => (n.querySelector('.setting-marks-note') || { textContent: '' }).textContent),
    line: page.querySelectorAll('.settings-kept-line').map((l) => [l.textContent, l.hidden]),
    first: page.firstChild.className });
"""


def _shown(scenario):
    return _node(LEVELS, LEVELS_DOM + PAGE, "const why = %s;\n%s" % (json.dumps(run_admins.SETTING_KEPT), scenario))


ANSWER = """
const answer = (kept, reset) => ({ version: '0.41.0', first_visit: false, new_count: 0, entries: [
    entry('password_reset_enabled', reset || 'essential', kept), entry('login_identifier', 'advanced', kept),
    entry('directory_discovery', 'essential')] });
const show = async (kept, reset) => { answers['/settings/catalogue'] = answer(kept, reset);
    await window.SettingsLevels.load(); return seen(); };
"""


def test_the_settings_it_only_reads_are_marked_and_off_and_the_page_says_why_once():
    got = _shown(ANSWER + "out(await show(why));")
    assert got["off"] == ["reset-on", "was-off", "login-with"], "not a button, a dialog's field or another setting's"
    assert got["marked"] == [["Read only"], ["Advanced", "Read only"], []]
    assert got["told"] == ["Read only.", ""]
    assert got["line"] == [[run_admins.SETTING_KEPT, False]] and "settings-kept-line" in got["first"]


def test_for_everybody_else_nothing_is_marked_and_what_was_off_stays_off():
    got = _shown(ANSWER + "out(await show());")
    assert got["off"] == ["was-off"] and got["marked"] == [[], ["Advanced"], []] and got["line"] == []


def test_the_next_administrator_in_the_same_tab_finds_the_fields_on_again():
    got = _shown(ANSWER + "await show(why); out(await show());")
    assert got["off"] == ["was-off"] and got["marked"] == [[], ["Advanced"], []]
    assert got["line"] == [["", True]]


def test_a_page_whose_marked_settings_are_all_out_of_sight_says_nothing_of_them():
    got = _shown(ANSWER + "out(await show(why, 'advanced'));")
    assert got["off"] == ["reset-on", "was-off", "login-with"] and got["line"] == []
