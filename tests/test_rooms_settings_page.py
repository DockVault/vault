"""The Chats and rooms settings page, run in Node on its own code (static/js/settings-retention.js), with the rows
the server sends arranged here:

  * where the deployment's profile holds secure rooms off, the room settings change nothing, so their group is not
    drawn; with rooms on, or held on, it is, under its heading;
  * a locked row says why: the server's words for a setting the profile holds or a lock that keeps its default (no
    .env line), and for a lock an .env line sets, that line and the restart the server's words leave out;
  * the Settings search does not offer the settings of a group the profile holds off (static/js/settings-levels.js).
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PAGE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
for (const id of ['retention-groups', 'chat-settings-groups']) {
    const box = document.createElement('div'); box.id = id; document.body.appendChild(box);
}
global.currentUser = { role: 'admin' };
global.showToast = () => {};
global.showConfirm = async () => false;
global.localStorage = { getItem: () => null, setItem: () => {} };
const ROW = (more) => Object.assign({ group: 'chat', label: 'A setting', help: '', kind: 'int', choices: [], unit: '',
    floor: false, ceiling: null, unlimited: null, editable: 'admin', locked: false, pinned: false, locked_reason: null,
    unavailable: null, reduction: null, value: 5, source: 'default', clamped: false, deployment: 5, stored: null,
    env: '', floor_env: null, ceiling_env: null, key: 'a_setting' }, more);
const SWITCH = (more) => ROW(Object.assign({ group: 'rooms', key: 'rooms_enabled', label: 'Secure rooms', kind: 'bool',
    value: true, deployment: true, env: 'ROOMS_ENABLED' }, more));
const CHAT = ROW({ key: 'chat_history_days', env: 'CHAT_HISTORY_DAYS' });
const ROOM = ROW({ group: 'rooms', key: 'rooms_guest_maximum', env: 'ROOMS_GUEST_MAXIMUM' });
let rows = [];
global.apiRequest = async (path) => {
    if (path === '/settings/managed') return { settings: rows, pending: [], pending_chain: {} };
    throw new Error('not arranged: ' + path);
};
require('./static/js/settings-retention.js');
const box = document.getElementById('chat-settings-groups');
const why = (key) => {
    const item = box.querySelectorAll('.retention-row').find((r) => r.dataset.setting === key);
    return item ? item.querySelectorAll('.retention-env').map((p) => p.textContent) : null;
};
const seen = {};
const arranged = {
    held_off: [CHAT, SWITCH({ value: false, deployment: false, locked: true, pinned: true,
                              locked_reason: 'PROFILE WORDS' }), ROOM],
    on: [CHAT, SWITCH({}), ROOM],
    held_on: [CHAT, SWITCH({ locked: true, pinned: true, locked_reason: 'PROFILE WORDS' }), ROOM],
    env_lock: [ROW({ key: 'chat_history_days', env: 'CHAT_HISTORY_DAYS', locked: true, source: 'locked',
                     locked_reason: 'SERVER WORDS FOR AN ENV LOCK' })],
    default_lock: [ROW({ key: 'chat_history_days', env: '', locked: true, source: 'locked',
                         locked_reason: 'SERVER WORDS FOR A KEPT DEFAULT' })],
};
for (const [name, arrangedRows] of Object.entries(arranged)) {
    rows = arrangedRows;
    await window.RetentionSettings.load();
    seen[name] = { groups: box.querySelectorAll('section').map((s) => s.dataset.group),
                   headings: box.querySelectorAll('h4').map((h) => h.textContent),
                   rooms_enabled: why('rooms_enabled'), chat_history_days: why('chat_history_days') };
}
const READERS = ROW({ group: 'calendar', key: 'calendar_readers', label: 'Who can open events', kind: 'enum',
    choices: ['choose_server', 'choose_nobody', 'server', 'nobody'], env: 'CALENDAR_READERS', source: 'admin',
    value: 'nobody', deployment: 'choose_server', stored: 'nobody' });
rows = [READERS];
await window.RetentionSettings.load();
seen.back = box.querySelectorAll('.retention-reset').map((b) => b.textContent);
rows = [{ ...READERS, locked: true, source: 'locked', stored: null, value: 'choose_nobody',
    deployment: 'choose_nobody' }];
await window.RetentionSettings.load();
seen.fixed = [box.querySelectorAll('strong').map((s) => s.textContent), why('calendar_readers')];
console.log(JSON.stringify(seen));
"""


def _run():
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = ("global.window = global;\n(async () => {\n" + PAGE
              + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_room_settings_are_drawn_only_where_rooms_are_not_held_off_and_a_lock_says_its_reason():
    seen = _run()
    # Held off by the profile: the room settings change nothing, so their group is not drawn; the chat's is.
    assert seen["held_off"]["groups"] == ["chat"] and seen["held_off"]["headings"] == [], seen
    assert seen["held_off"]["rooms_enabled"] is None
    for name in ("on", "held_on"):
        assert seen[name]["groups"] == ["chat", "rooms"] and seen[name]["headings"] == ["Secure rooms"], seen
    # The profile's hold says the server's words.
    assert seen["held_on"]["rooms_enabled"] == ["PROFILE WORDS"], seen
    assert seen["on"]["rooms_enabled"] == [], seen
    # A lock an .env line sets says that line and the restart; the server's words are for what no line sets.
    (env_lock,) = seen["env_lock"]["chat_history_days"]
    assert env_lock == ("Set by your provider and locked (SETTINGS_LOCKED_KEYS). Whoever runs the vault changes it: "
                        "CHAT_HISTORY_DAYS=5 in .env, then restart the vault (python dockvault.py restart)."), seen
    assert seen["default_lock"]["chat_history_days"] == ["SERVER WORDS FOR A KEPT DEFAULT"], seen


def test_a_choice_is_named_by_its_words_everywhere_and_by_its_own_name_only_in_the_env_line():
    """Beside the list as in it. Mutation: a choice is shown as the word it is stored as: caught."""
    seen = _run()
    assert seen["back"] == ["Use the deployment's value (People choose, Vault is proposed)"], seen
    values, (line,) = seen["fixed"]
    assert values == ["People choose, Nobody else is proposed"], seen
    assert "CALENDAR_READERS=choose_nobody in .env" in line, seen


def test_the_settings_search_leaves_out_what_the_catalogue_holds_off():
    """The search offers every catalogue entry a page has not drawn (a row drawn only when its page opens). A setting
    of a group the profile holds off is never drawn: it is left out, or a press of it waits for a row that never
    comes (app/core/settings_catalogue.py GROUP_SWITCHES)."""
    src = (ROOT / "static" / "js" / "settings-levels.js").read_text(encoding="utf-8")
    body = src[src.index("    function candidates() {"):src.index("    function search(query) {")]
    each = body[body.index("S.data.entries.forEach((e) => {"):]
    assert each.index("if (e.held_off) return;") < each.index("found[e.key] ||")
