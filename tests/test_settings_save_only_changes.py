"""A save in Settings sends only what was changed on the page (static/js/app.js, static/js/settings-records.js).

Two administrators can have Settings open at once. A save that sent every field as it was when the page opened put
back what the other one had changed since, and said "saved". Now each save sends the fields changed here and no
others: "Save All Changes" on every tab, the second-factor policy and its table of actions, the rate limits, the log
switches, the recording levels and the notice, the three kinds of tags, the sending profiles and the email templates.
A field emptied on purpose is sent as empty, a switch this page never read is never sent, and a save with nothing
changed sends nothing and says so.

The page's side runs its own scripts whole under Node (tests/js/whole_page.js), with the server stood in for: it
merges what it is sent, as the routes do. The routes' side, where a field a save leaves out keeps its value, runs on a
throwaway SQLite database. Offline. The same with two signed-in administrators in browsers:
tests/test_ui_settings_two_administrators.py."""
import inspect
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.core.models import AuditLog, RoleEnum, SecondFactorAction, User  # noqa: E402
from app.core.second_factor_actions import ACTION_META  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

# What the stand-in server holds: nothing at a default the form would show by itself, and every key of the save.
STORED = {
    "app_name": "Acme Vault", "app_description": "Files of Acme", "max_file_size": 200,
    "allowed_file_types": ["pdf", "docx"], "password_min_length": 14, "require_uppercase": True,
    "require_lowercase": False, "require_numbers": True, "require_special": False, "session_timeout": 45,
    "session_renewal_max_hours": 12, "default_user_quota": 20, "max_vaults_per_user": 6, "max_vault_size": 30,
    "deployment_storage_limit_gb": 500, "zero_knowledge_enabled": True, "force_zero_knowledge": False,
    "directory_search_scope": "same_department", "force_no_remember_vault_password": True, "zk_idle_lock_minutes": 15,
    "temp_passcodes_enabled": True, "temp_passcode_allow_custom": False, "temp_passcode_one_time_default": True,
    "temp_passcode_single_vault_only": False, "temp_passcode_require_uppercase": True,
    "temp_passcode_require_lowercase": False, "temp_passcode_require_numbers": True,
    "temp_passcode_require_special": False, "temp_passcode_min_length": 20, "temp_passcode_max_lifetime_minutes": 90,
    "max_temp_creds_per_user": 4, "temp_cred_allow_zk_vaults": False, "app_full_name": "Acme Vault Service",
    "app_tagline": "Kept safe", "company_name": "Acme", "support_email": "help@acme.example",
    "copyright_holder": "Acme Ltd", "company_url": "https://acme.example", "website_url": "https://www.acme.example",
    "docs_url": "https://docs.acme.example", "privacy_policy_url": "https://acme.example/privacy",
    "primary_color": "#112233", "secondary_color": "#223344", "accent_color": "#334455", "success_color": "#445566",
    "warning_color": "#556677", "error_color": "#667788", "text_color": "#778899", "background_color": "#8899aa",
    "show_name_beside_logo": False, "sftp_require_temp_cred_groups": ["g1"], "standard_vault_allowed_groups": ["g2"],
    "sharing_enabled": True, "public_note_links_enabled": False, "public_file_links_enabled": True,
    "public_receivers_enabled": False, "link_terminal_enabled": False, "public_note_link_user_cap": 11,
    "public_receiver_user_cap": 12, "tell_whats_new": False,
    "receiver_max_open_days": 13, "receiver_keep_days_after_close": 14, "note_max_chars": 5000,
    "invite_enabled": True, "signup_enabled": False, "invite_ttl_hours": 48, "signup_email_domain_mode": "denylist",
    "email_requirement": "optional", "login_identifier": "either", "signup_email_domains": ["a.example"],
    "email_change_requires_verification": True, "email_change_otp_ttl_minutes": 9, "password_reset_enabled": True,
    "password_reset_ttl_minutes": 8,
}

PRELUDE = r"""
const { document, made, print } = require('./tests/js/whole_page.js').load(OPTIONS);
const $ = (id) => document.getElementById(id);
const copy = (v) => JSON.parse(JSON.stringify(v));
const server = {                       // what the server holds, by the path that reads and writes it
    settings: Object.assign({ smtp_configured: true }, STORED),
    '/groups': [{ id: 'g1', name: 'One' }, { id: 'g2', name: 'Two' }, { id: 'g3', name: 'Three' }],
    '/version': { version: '9.9.9' }, '/zk-enabled': { plan_force_zero_knowledge: false },
};
const sent = [], said = [], asked = [], hold = {};
const hidden = new Set();              // keys GET /settings does not answer with
let refuse = null;                     // what the next write is refused with
global.apiRequest = async (path, options) => {
    const o = options || {}, method = o.method || 'GET';
    asked.push(method + ' ' + path);
    if (hold[path]) await hold[path];
    if (method !== 'GET') {
        const body = JSON.parse(o.body);
        sent.push([method + ' ' + path, copy(body)]);
        if (refuse) { const e = refuse; refuse = null; throw e; }
        if (path === '/settings') { Object.assign(server.settings, body); return {}; }
        return server.write ? server.write(path, body, method) : {};
    }
    if (path === '/settings') {
        const all = copy(server.settings);
        hidden.forEach((k) => { delete all[k]; });
        return all;
    }
    if (server[path] instanceof Error) throw server[path];
    if (path in server) return copy(server[path]);
    throw new Error('Not arranged: ' + method + ' ' + path);
};
global.showSuccess = (m) => { said.push('ok: ' + m); };
global.showError = (m) => { said.push('error: ' + m); };
global.showInfo = (m) => { said.push('info: ' + m); };
global.showWarning = (m) => { said.push('warning: ' + m); };
global.showToast = (m, kind) => { said.push((kind || 'info') + ': ' + m); };
global.showConfirm = async () => true;
const bodies = () => sent.map((s) => s[1]);
const settle = async () => { for (let i = 0; i < 20; i++) await null; };
const NOTHING = 'Nothing was changed, so nothing was saved.';
"""


def _node(scenario, report="{ sent, said }", scripts=(), missing=()):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    program = (f"const STORED = {json.dumps(STORED)};\n"
               f"const OPTIONS = {json.dumps({'scripts': list(scripts), 'missing': list(missing)})};\n"
               + "(async () => {\n" + PRELUDE + scenario + "\nprint(JSON.stringify(" + report + "));\nprocess.exit(0);"
               + "\n})().catch((e) => { process.stdout.write('FAILED ' + e.stack); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=program, capture_output=True, text=True, encoding="utf-8", timeout=90,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


# ------------------------------------------------------------------------------------------- "Save All Changes"

def test_each_field_alone_is_saved_alone_on_every_tab():
    """Every field "Save All Changes" covers, changed one at a time, sends that one setting: whatever its kind."""
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    switches = [tag.group(1) for tag in re.finditer(r'<input[^>]*\bid="([^"]+)"[^>]*>', page)
                if 'type="checkbox"' in tag.group(0)]
    got = _node(f"const SWITCHES = {json.dumps(switches)};\n" + r"""
await loadSettings();
const by = {};
const one = async (name, change) => {
    server.settings = Object.assign({ smtp_configured: true }, copy(STORED));
    await loadSettings();
    change(); sent.length = 0;
    await saveAllSettings();
    if (sent.length) by[name] = bodies().map((b) => Object.keys(b));
};
for (const id of Object.keys(made).filter((k) => k.startsWith('setting-') && !k.startsWith('setting-mfa-'))) {
    await one(id, () => { if (SWITCHES.includes(id)) $(id).checked = !$(id).checked; else $(id).value = '77'; });
}
await one('departments that need a temporary credential', () => { sftpRequireTempCredGroups = ['g1', 'g3']; });
await one('departments exempt from zero-knowledge', () => { standardVaultAllowedGroups = []; });
await one('sign-up domains', () => { accountsDomains = ['b.example']; });
await one('the name beside the logo', () => { $('setting-brand-show-name').click(); });
""", "by")
    more = {name: saves for name, saves in got.items() if len(saves) != 1 or len(saves[0]) != 1}
    assert not more, more
    assert {saves[0][0] for saves in got.values()} == set(STORED)


def test_what_another_administrator_changed_meanwhile_stays():
    got = _node(r"""
await loadSettings();
// Meanwhile every other setting is changed by someone else.
const theirs = {};
for (const [k, v] of Object.entries(STORED)) {
    if (k === 'app_name') continue;
    theirs[k] = typeof v === 'boolean' ? !v : typeof v === 'number' ? v + 1 : Array.isArray(v) ? [] : v + 'x';
}
Object.assign(server.settings, theirs);
$('setting-app-name').value = 'Acme Files';
await saveAllSettings();
const lost = Object.keys(theirs).filter((k) => JSON.stringify(server.settings[k]) !== JSON.stringify(theirs[k]));
""", "{ lost, name: server.settings.app_name, said }")
    assert got == {"lost": [], "name": "Acme Files", "said": ["ok: Settings saved successfully"]}


@pytest.mark.parametrize("field, key, empty", [
    ("setting-app-name", "app_name", ""),
    ("setting-brand-support-email", "support_email", ""),
    ("setting-allowed-types", "allowed_file_types", []),
    ("setting-max-file-size", "max_file_size", 0),
    ("setting-default-quota", "default_user_quota", 0),
    ("setting-session-timeout", "session_timeout", 0),
    ("setting-deployment-storage", "deployment_storage_limit_gb", None),
    ("setting-receiver-max-open-days", "receiver_max_open_days", None),
    ("setting-receiver-keep-days-after-close", "receiver_keep_days_after_close", None),
])
def test_a_field_emptied_on_purpose_is_saved_as_empty(field, key, empty):
    got = _node(f"""
await loadSettings();
$({json.dumps(field)}).value = '';
await saveAllSettings();
""")
    assert got == {"sent": [["PUT /settings", {key: empty}]], "said": ["ok: Settings saved successfully"]}


@pytest.mark.parametrize("field, words", [
    ("setting-password-min-length", "Minimum Password Length"),
    ("setting-temp-passcode-min-length", "Minimum passcode length"),
    ("setting-public-note-link-user-cap", "Maximum active links per user (note links)"),
    ("setting-public-receiver-user-cap", "Maximum active links per user (upload links)"),
    ("setting-note-max-chars", "Maximum note size (characters)"),
    ("setting-invite-ttl-hours", "Invitation link lifetime (hours)"),
    ("setting-email-change-otp-ttl-minutes", "Verification code lifetime (minutes)"),
    ("setting-password-reset-ttl-minutes", "Reset link lifetime (minutes)"),
])
def test_a_number_that_cannot_be_empty_is_named_and_nothing_is_saved(field, words):
    """It used to be left out of the save without a word, and the page said "saved" beside the empty field."""
    got = _node(f"""
await loadSettings();
$({json.dumps(field)}).value = '';
$('setting-app-name').value = 'Acme Files';
await saveAllSettings();
""")
    assert got == {"sent": [], "said": [f'error: "{words}" cannot be empty. Enter a number and save again.']}


def test_a_switch_this_page_never_read_is_never_sent():
    """The server's answer lacks them: the page shows them off, and a save of something else must not turn them off."""
    got = _node(r"""
const off = Object.keys(STORED).filter((k) => typeof STORED[k] === 'boolean');
off.forEach((k) => hidden.add(k));
await loadSettings();
off.forEach((k) => { server.settings[k] = true; });
$('setting-app-description').value = 'Changed';
await saveAllSettings();
""", "{ sent, stillOn: off.every((k) => server.settings[k] === true) }")
    assert got == {"sent": [["PUT /settings", {"app_description": "Changed"}]], "stillOn": True}


def test_nothing_is_saved_before_the_settings_are_on_the_page_or_when_they_could_not_be_read():
    got = _node(r"""
await saveAllSettings();                                       // before any load
let go; hold['/settings'] = new Promise((r) => { go = r; });
const loading = loadSettings();
$('setting-app-name').value = 'Typed too early';
await saveAllSettings();                                       // while they are on their way
delete hold['/settings']; go(); await loading;
const read = global.apiRequest;
global.apiRequest = async () => { throw new Error('busy'); };
const again = await loadSettings();                            // and after a read that failed
$('setting-app-name').value = 'Typed after';
global.apiRequest = read;
await saveAllSettings();
await loadSettings();
hold['/settings'] = new Promise((r) => { go = r; });
const later = loadSettings();
$('setting-app-name').value = 'Typed over soon';
await saveAllSettings();                                       // read before, and on their way again
delete hold['/settings']; go(); await later;
""", "{ sent, said, again }")
    unread = "error: The settings are not loaded, so nothing can be saved yet."
    assert got == {"sent": [], "said": [unread] * 4, "again": False}


def test_a_field_that_was_not_read_is_never_a_change():
    got = _node("", "[changedFields({ a: false, b: 2, c: [2, 1] }, { b: 2, c: [1, 2] }), changedFields({ a: 1 }, {}),"
                    " changedFields({ a: false, b: null }, { a: true, b: 3 })]")
    assert got == [{}, {}, {"a": False, "b": None}]


def test_what_is_typed_while_the_page_still_loads_the_rest_is_kept_and_saved():
    got = _node(r"""
let go; hold['/version'] = new Promise((r) => { go = r; });
const loading = loadSettings();
await settle();
$('setting-password-min-length').value = '22';
$('setting-sharing-enabled').checked = false;
$('setting-invite-ttl-hours').value = '3';
go(); await loading;
await saveAllSettings();
""", "bodies()")
    assert got == [{"password_min_length": 22, "sharing_enabled": False, "invite_ttl_hours": 3}]


def test_a_save_with_nothing_changed_sends_nothing_and_says_so():
    got = _node(r"""
await loadSettings();
await saveAllSettings();
$('setting-app-name').value = 'Acme Files';
await saveAllSettings();
await saveAllSettings();                                       // the same again: it is saved already
""")
    nothing = "info: Nothing was changed, so nothing was saved."
    assert got["sent"] == [["PUT /settings", {"app_name": "Acme Files"}]]
    assert got["said"] == [nothing, "ok: Settings saved successfully", nothing]


def test_a_second_save_sends_what_changed_since_the_first_and_a_refused_one_is_sent_again():
    got = _node(r"""
await loadSettings();
$('setting-app-name').value = 'One'; await saveAllSettings();
$('setting-app-name').value = 'Acme Vault'; await saveAllSettings();      // back to what it was at first
$('setting-session-timeout').value = '60';
refuse = new Error('No.');
await saveAllSettings();
await saveAllSettings();
""")
    assert [body for _, body in got["sent"]] == [{"app_name": "One"}, {"app_name": "Acme Vault"},
                                                 {"session_timeout": 60}, {"session_timeout": 60}]
    assert got["said"][2] == "error: Failed to save settings: No."


def test_a_zero_knowledge_switch_the_page_locked_is_never_sent():
    got = _node(r"""
server.settings.zero_knowledge_switches_locked = 'The plan has no zero-knowledge.';
server.settings.zero_knowledge_in_effect = false;                        // shown, and not what is saved
await loadSettings();
$('setting-app-name').value = 'One'; await saveAllSettings();
delete server.settings.zero_knowledge_switches_locked;
server['/zk-enabled'] = { plan_force_zero_knowledge: true };             // the plan ticks and locks both
await loadSettings();
$('setting-app-name').value = 'Two'; await saveAllSettings();
""", "{ sent, zk: [server.settings.zero_knowledge_enabled, server.settings.force_zero_knowledge] }")
    assert [body for _, body in got["sent"]] == [{"app_name": "One"}, {"app_name": "Two"}]
    assert got["zk"] == [True, False]


def test_the_department_lists_are_sent_only_when_changed_and_never_without_the_departments():
    got = _node(r"""
server.settings.sftp_require_temp_cred_groups = ['gone', 'g2', 'g1'];    // a department deleted since
await loadSettings();
$('setting-app-name').value = 'One'; await saveAllSettings();
sftpRequireTempCredGroups = ['g1', 'g2']; await saveAllSettings();       // the same ones, in another order
$('setting-app-name').value = 'Two'; await saveAllSettings();
sftpRequireTempCredGroups = ['g2']; await saveAllSettings();
server['/groups'] = new Error('busy');
await loadSettings();
sftpRequireTempCredGroups = []; standardVaultAllowedGroups = ['g3'];     // nothing the read-only pickers can do
$('setting-app-name').value = 'Three'; await saveAllSettings();
""", "bodies()")
    assert got == [{"app_name": "One"}, {"app_name": "Two"}, {"sftp_require_temp_cred_groups": ["g2"]},
                   {"app_name": "Three"}]


def test_the_email_verification_switch_is_not_sent_while_mail_is_not_set_up():
    got = _node(r"""
server.settings.smtp_configured = false;
await loadSettings();
$('setting-email-change-verification').checked = false;
$('setting-app-name').value = 'One'; await saveAllSettings();
""", "bodies()")
    assert got == [{"app_name": "One"}]


def test_two_session_limits_that_contradict_each_other_are_refused_whichever_was_changed():
    """The server compares them only when both are in one save."""
    got = _node(r"""
await loadSettings();                                                    // 45 minutes, 12 hours
$('setting-session-timeout').value = '721'; await saveAllSettings();
$('setting-session-timeout').value = '720'; await saveAllSettings();
$('setting-session-renewal-max').value = '11'; await saveAllSettings();
$('setting-session-renewal-max').value = ''; await saveAllSettings();    // no limit of its own
""")
    why = ('error: "Stay signed in for at most (hours)" must be at least as long as "Session Timeout (minutes)".')
    assert [body for _, body in got["sent"]] == [{"session_timeout": 720}, {"session_renewal_max_hours": 0}]
    assert [said for said in got["said"] if said.startswith("error")] == [why, why]


# --------------------------------------------------------------------------------- the cards with a save of their own

def test_the_second_factor_policy_sends_the_field_changed():
    got = _node(r"""
Object.assign(server.settings, { mfa_mode: 'optional', mfa_sftp_policy: 'allow', mfa_email_code_ttl_minutes: 5 });
await loadSettings();
Object.assign(server.settings, { mfa_mode: 'required', mfa_email_code_ttl_minutes: 9 });     // by someone else
$('setting-mfa-sftp-policy').value = 'temp_credential_only';
await saveMfaPolicy();
await saveMfaPolicy(); const nothing = $('mfa-policy-msg').textContent;
$('setting-mfa-email-ttl').value = '';
await saveMfaPolicy(); const empty = $('mfa-policy-msg').textContent;
""", "{ sent: bodies(), mode: server.settings.mfa_mode, ttl: server.settings.mfa_email_code_ttl_minutes, nothing,"
     " empty }")
    assert got == {"sent": [{"mfa_sftp_policy": "temp_credential_only"}], "mode": "required", "ttl": 9,
                   "nothing": "Nothing was changed, so nothing was saved.",
                   "empty": '"Email code lifetime (minutes)" cannot be empty. Enter a number and save again.'}


def test_the_departments_that_must_use_a_second_factor_are_chosen_on_the_page():
    """The rule could only be set with a request of one's own. A choice is sent alone; a department that is gone, and
    a list of departments that could not be read, change nothing."""
    got = _node(r"""
Object.assign(server.settings, { mfa_mode: 'optional', mfa_sftp_policy: 'allow', mfa_email_code_ttl_minutes: 5,
    mfa_required_group_ids: ['g1', 'gone'] });
$('mfa-required-group-picker');
await loadSettings(); await settle();
const chips = () => $('mfa-required-group-picker').querySelectorAll('.chip').map((c) => c.textContent);
const before = chips();
await saveMfaPolicy(); const nothing = $('mfa-policy-msg').textContent;
mfaRequiredGroups = [...mfaRequiredGroups, 'g3']; renderMfaGroupPicker();
const picked = chips();
await saveMfaPolicy(); const stored = copy(server.settings.mfa_required_group_ids);
server['/groups'] = new Error('Busy.');
await loadSettings(); await settle();
$('setting-mfa-mode').value = 'required';
mfaRequiredGroups = [];                                                   // whatever a page without the list holds
await saveMfaPolicy();
""", "{ sent: bodies(), before, nothing, picked, stored }")
    assert got == {"before": ["One"], "nothing": "Nothing was changed, so nothing was saved.",
                   "picked": ["One", "Three"], "stored": ["g1", "g3"],
                   "sent": [{"mfa_required_group_ids": ["g1", "g3"]}, {"mfa_mode": "required"}]}


def test_the_table_of_second_factor_actions_sends_the_toggles_changed():
    got = _node(r"""
const table = document.createElement('div'); table.id = 'mfa-actions-table'; document.body.appendChild(table);
const rows = [{ key: 'a', name: 'A', require_otp: true, require_password: false },
              { key: 'b', name: 'B', require_otp: false, require_password: false }];
renderMfaActions(rows);
const wanted = (body, r) => body.actions.find((x) => x.key === r.key);
server.write = (path, body) => ({ actions: rows.map((r) => Object.assign({}, r, wanted(body, r))) });
const box = (key, field) => table.querySelectorAll('input[data-mfa-key]')
    .find((i) => i.dataset.mfaKey === key && i.dataset.mfaField === field);
box('b', 'require_password').checked = true;
await saveMfaActions();
box('a', 'require_otp').checked = false; box('a', 'require_otp').checked = true;     // and back
await saveMfaActions();
""", "{ sent, message: $('mfa-actions-msg').textContent }")
    assert got == {"sent": [["PUT /second-factor/actions", {"actions": [{"key": "b", "require_password": True}]}]],
                   "message": "Nothing was changed, so nothing was saved."}


def test_the_rate_limits_send_the_rows_changed():
    got = _node(r"""
const host = document.createElement('div'); host.id = 'rate-limit-settings'; document.body.appendChild(host);
const row = (key, custom) => ({ key, group: 'login', label: key, unit: 'n', description: '', when: '', deployment: 5,
                                custom, effective: custom || 5, min: 1, max: 100 });
server.settings.rate_limit_settings = [row('one', 7), row('two', null), row('three', 9), row('four', 8)];
await loadSettings();
const part = (key, cls) => host.querySelectorAll('.rl-row').find((r) => r.dataset.key === key).querySelector(cls);
await saveRateLimits(); const nothing = $('rate-limit-msg').textContent;
part('two', '.rl-override').checked = true; part('two', '.rl-custom').value = '0';
await saveRateLimits(); const low = $('rate-limit-msg').textContent;                   // 0 is no limit to choose
part('two', '.rl-custom').value = '12';
part('three', '.rl-override').checked = false;
await saveRateLimits();
""", "{ sent: bodies(), nothing, low }")
    assert got["sent"] == [{"two": 12, "three": 0}]
    assert got["nothing"] == "Nothing was changed, so nothing was saved."
    assert got["low"].startswith("Enter a whole number between 1 and 100")


def test_save_all_changes_names_the_cards_that_have_a_save_of_their_own():
    """It said "Nothing was changed" beside a change it does not send, or saved the rest and said nothing of it."""
    got = _node(_LEVELS + r"""
const actions = document.createElement('div'); actions.id = 'mfa-actions-table'; document.body.appendChild(actions);
const host = document.createElement('div'); host.id = 'rate-limit-settings'; document.body.appendChild(host);
$('mfa-required-group-picker');
Object.assign(server.settings, { mfa_mode: 'optional', mfa_sftp_policy: 'allow', mfa_email_code_ttl_minutes: 5,
    mfa_required_group_ids: ['gone', 'g1'],                               // the first was deleted: no change made here
    recording_notice_legal_basis: 'Law', recording_notice_contact: 'dpo@acme.example',
    rate_limit_settings: [{ key: 'one', group: 'login', label: 'one', unit: 'n', description: '', when: '',
                            deployment: 5, custom: 7, effective: 7, min: 1, max: 100 }] });
await loadSettings(); await settle();
renderMfaActions([{ key: 'a', name: 'A', require_otp: true, require_password: false }]);
await RecordingLevels.load(); await settle();
const alone = [];
const each = async (change, back) => { change(); await saveAllSettings(); alone.push(said.splice(0)); back(); };
const box = actions.querySelectorAll('input[data-mfa-key]')[0];
const [limit, on] = ['.rl-custom', '.rl-override'].map((cls) => host.querySelector('.rl-row').querySelector(cls));
const level = (value) => table.querySelectorAll('input').find((i) => i.name === 'recording-level-ip'
    && i.value === value).dispatch('change');
await saveAllSettings(); alone.push(said.splice(0));
await each(() => { $('setting-mfa-mode').value = 'required'; }, () => { $('setting-mfa-mode').value = 'optional'; });
await each(() => { box.checked = false; }, () => { box.checked = true; });
await each(() => { limit.value = '9'; }, () => { limit.value = '7'; });
await each(() => { on.checked = false; }, () => { on.checked = true; });
await each(() => level('none'), () => level('full'));
await each(() => { $('recording-notice-contact').value = 'x@acme.example'; },
           () => { $('recording-notice-contact').value = 'dpo@acme.example'; });
await saveAllSettings(); alone.push(said.splice(0));
server['/settings/recording'].locked = true;                             // no button would save it: not named
await RecordingLevels.load(); await settle();
level('none'); await saveAllSettings(); alone.push(said.splice(0));
limit.value = '9'; box.checked = false; $('setting-app-name').value = 'Acme Files';
await saveAllSettings();
""", "{ alone, sent, said }", scripts=["settings-records.js"])

    def left(card, button):
        return f'Your change under "{card}" is not saved yet: press "{button}" there.'

    nothing = ["info: Nothing was changed, so nothing was saved."]
    step_up = left("Step-up: actions that require a second factor", "Save requirements")
    limits = left("Rate limits", "Save rate limits")
    assert got["alone"] == [
        nothing, ["info: " + left("Two-factor authentication (MFA)", "Save MFA policy")], ["info: " + step_up],
        ["info: " + limits], ["info: " + limits], ["info: " + left("What is recorded", "Save recording levels")],
        ["info: " + left("The notice users see", "Save the notice")], nothing, nothing]
    assert got["sent"] == [["PUT /settings", {"app_name": "Acme Files"}]]
    assert got["said"] == ["ok: Settings saved successfully", f"info: {step_up} {limits}"]


def test_the_cards_and_buttons_named_are_those_on_the_page():
    import re
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    source = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    named = re.findall(r"waiting\.push\(\['([^']+)', '([^']+)'\]\)", source)
    named += re.findall(r"cards\.push\(\['([^']+)', '([^']+)'\]\)",
                        (ROOT / "static" / "js" / "settings-records.js").read_text(encoding="utf-8"))
    assert len(named) == 5
    for card, button in named:
        assert page.count(f"<h3>{card}</h3>") == 1, card
        assert re.search(rf"<button[^>]*>\s*{re.escape(button)}\s*</button>", page), button


def test_an_arrow_key_shows_a_department_and_enter_adds_it():
    """On a closed list each press of an arrow key says "change": every department on the way was added."""
    got = _node(r"""
$('mfa-required-group-picker');
Object.assign(server.settings, { mfa_mode: 'optional', mfa_sftp_policy: 'allow', mfa_email_code_ttl_minutes: 5 });
await loadSettings(); await settle();
const timers = []; global.setTimeout = (fn) => { timers.push(fn); return timers.length; };
const picker = $('mfa-required-group-picker');
const list = () => picker.querySelector('select');
const hint = () => picker.querySelector('.add-group-row [role="status"]').textContent;
const press = (key, value) => {                      // as a browser does: the key, then the change it makes
    const e = list().dispatch('keydown', { key, preventDefault() { this.stopped = true; } });
    if (value !== undefined) { list().value = value; list().dispatch('change'); }
    timers.splice(0).forEach((fn) => fn());
    return !!e.stopped;
};
const steps = [];
const now = () => steps.push([mfaRequiredGroups.slice(), list().value, hint()]);
press('ArrowDown', 'g1'); now();
press('ArrowDown', 'g3'); now();
steps.push(press('Enter')); now();
press('o', 'g1'); now();
list().dispatch('blur'); now();
steps.push(press('Enter')); now();
list().value = 'g1'; list().dispatch('change'); now();       // chosen in the open list
""", "steps")
    ask = "Press Enter to add it."
    assert got == [[[], "g1", ask], [[], "g3", ask], True, [["g3"], "", ""], [["g3"], "g1", ask], [["g3"], "", ""],
                   False, [["g3"], "", ""], [["g3", "g1"], "", ""]]


def test_a_log_switch_sends_that_component_alone():
    got = _node(r"""
window._logSettings = { flags: { api: false, sftp: false } };              // as this page read them
server.write = (path, body) => ({ flags: Object.assign({ api: true, sftp: false }, body.flags) });
await saveLogFlag('sftp', true);
""", "{ sent, flags: window._logSettings.flags }")
    assert got == {"sent": [["PUT /settings/logs", {"flags": {"sftp": True}}]], "flags": {"api": True, "sftp": True}}


_LEVELS = r"""
const table = document.createElement('table'); table.id = 'recording-levels-table';
table.appendChild(document.createElement('tbody')); document.body.appendChild(table);
const kind = (key, level) => ({ key, label: key, level, limit: 'full', limit_source: 'default',
    choices: ['none', 'full'].map((l) => ({ level: l, label: l, allowed: true, sample: 'x' })) });
const levels = (ip, names) => ({ version: 3, kinds: [kind('ip', ip), kind('names', names)], presets: [], history: [],
                                 ip_full_days: 0 });
server['/settings/recording'] = levels('full', 'none');
"""


def test_the_recording_levels_send_the_kinds_changed():
    got = _node(_LEVELS + r"""
server.write = () => Object.assign({ status: 'saved' }, levels('none', 'none'));
await RecordingLevels.load(); await settle();
table.querySelectorAll('input').find((i) => i.name === 'recording-level-ip' && i.value === 'none').dispatch('change');
await RecordingLevels.save();
await RecordingLevels.save();                                              // nothing chosen since
""", "sent", scripts=["settings-records.js"])
    assert got == [["PUT /settings/recording", {"levels": {"ip": "none"}}]]


def test_the_notice_sends_the_line_changed_and_never_a_blank_it_could_not_read():
    got = _node(_LEVELS + r"""
Object.assign(server.settings, { recording_notice_legal_basis: 'Law', recording_notice_contact: 'dpo@acme.example' });
const press = async () => { document.listeners.click.forEach((f) => f({ target: { closest: (s) =>
    s === '#recording-notice-save' } })); await settle(); };
await RecordingLevels.load(); await settle();
server.settings.recording_notice_legal_basis = 'Another law';              // by someone else
$('recording-notice-contact').value = 'privacy@acme.example';
await press(); await press();
const read = global.apiRequest;
global.apiRequest = async (path, o) => { if (path === '/settings' && !(o || {}).method) throw new Error('busy');
    return read(path, o); };
$('recording-notice-basis').value = ''; $('recording-notice-contact').value = '';
await RecordingLevels.load(); await settle();
await press();
""", "{ sent, said, basis: server.settings.recording_notice_legal_basis }", scripts=["settings-records.js"])
    assert got == {
        "sent": [["PUT /settings", {"recording_notice_contact": "privacy@acme.example"}]], "basis": "Another law",
        "said": ["success: The notice is saved", "info: Nothing was changed, so nothing was saved.",
                 "error: The notice could not be read, so it cannot be saved yet. Open this page again."]}


SHARE_TAG = {"id": "t1", "name": "Normal", "description": "For all", "color": "#112233", "max_lifetime_minutes": 9000,
             "default_lifetime_minutes": 60, "max_recipients_cap": 5, "max_recipients_default": 2,
             "max_downloads_cap": None, "max_downloads_default": None, "allowed_audiences": ["users"],
             "allow_view_only": True, "default_view_only": False, "force_view_only": False, "view_only_preview": False,
             "allow_custom": False, "auto_enroll_new_users": True, "allowed_department_ids": ["g1"],
             "allowed_user_ids": [], "blocked_user_ids": [], "is_active": True}
NOTE_TAG = {"id": "t1", "name": "Note", "description": None, "border_color": "#112233", "icon": None,
            "min_token_len": 12, "max_ttl_hours": 48, "default_ttl_hours": 24, "require_secret": "pin",
            "min_pin_len": 6, "password_min_len": 10, "password_require_alnum": True, "max_uses_cap": 3,
            "auto_enroll_new_users": False, "is_active": True, "allowed_targets": ["file"]}
DROP_TAG = {"id": "t1", "name": "Drop", "description": None, "border_color": None, "icon": None, "min_token_len": 12,
            "max_ttl_hours": 48, "default_ttl_hours": 24, "require_secret": "none", "min_pin_len": 6,
            "password_min_len": 10, "password_require_alnum": True, "max_uploads_cap": 3,
            "max_file_bytes_cap": 1572864, "max_total_bytes_cap": 1048576, "retention_max_days": 30,
            "retention_default_days": None, "auto_enroll_new_users": False, "is_active": True}


@pytest.mark.parametrize("path, tag, opens, saves, field, value, changes", [
    ("/share-tags", SHARE_TAG, "openShareTagEditor", "saveShareTag", "share-tag-max-recipients-cap", "",
     {"max_recipients_cap": None}),
    ("/share-tags", SHARE_TAG, "openShareTagEditor", "saveShareTag", "share-tag-allow-view-only", False,
     {"allow_view_only": False}),
    ("/note-link-tags", NOTE_TAG, "openNoteLinkTagEditor", "saveNoteLinkTag", "nl-tag-max-uses", "",
     {"max_uses_cap": None}),
    ("/receiver-tags", DROP_TAG, "openReceiverTagEditor", "saveReceiverTag", "rt-tag-active", False,
     {"is_active": False}),
], ids=["share tag, a cap cleared", "share tag, a switch", "note link type", "upload link type"])
def test_a_tag_sends_the_fields_changed_since_its_editor_opened(path, tag, opens, saves, field, value, changes):
    how = "checked" if isinstance(value, bool) else "value"
    got = _node(f"""
const tag = {json.dumps(tag)};
settingsAllGroups = server['/groups'];
{opens}(tag);
await {saves}();                                                          // opened and saved: nothing changed
{opens}(tag);
$({json.dumps(field)}).{how} = {json.dumps(value)};
await {saves}();
""")
    assert got["sent"] == [[f"PATCH {path}/t1", changes]]
    assert got["said"][0] == "info: Nothing was changed, so nothing was saved."
    assert got["said"][1].startswith("ok: ")


def test_a_new_tag_is_sent_whole():
    got = _node(r"""
openNoteLinkTagEditor(null); $('nl-tag-name').value = 'New'; await saveNoteLinkTag();
openReceiverTagEditor(null); $('rt-tag-name').value = 'New'; await saveReceiverTag();
openShareTagEditor(null); $('share-tag-name').value = 'New'; await saveShareTag();
""", "sent.map((s) => [s[0], s[1].name, Object.keys(s[1]).length])")
    assert got == [["POST /note-link-tags", "New", len(NOTE_TAG) - 1],
                   ["POST /receiver-tags", "New", len(DROP_TAG) - 1],
                   ["POST /share-tags", "New", len(SHARE_TAG) - 2]]


PROFILE = {"id": "p1", "name": "Main", "description": "", "smtp_server": "mail.acme.example", "smtp_port": 587,
           "smtp_username": "vault", "from_email": "vault@acme.example", "from_name": "Vault", "is_default": True,
           "has_password": True, "smtp_allow_insecure_tls": False}
_PROFILES = f"const profile = {json.dumps(PROFILE)};\nserver['/email/profiles'] = {{ profiles: [profile] }};\n"


def test_a_sending_profile_keeps_what_someone_else_saved_since_it_was_opened():
    """The server takes a profile whole: the one it has now, with the fields changed here put over it."""
    got = _node(_PROFILES + r"""
openEmailProfileModal(profile);
await saveEmailProfile();                                                 // nothing changed
openEmailProfileModal(profile);
Object.assign(server['/email/profiles'].profiles[0] = Object.assign({}, profile),
              { smtp_server: 'new.acme.example', is_default: false, from_name: 'Acme' });
$('ep-name').value = 'Renamed';
await saveEmailProfile();
""")
    assert got["said"] == ["info: Nothing was changed, so nothing was saved.", "ok: Sending profile saved"]
    assert got["sent"] == [["PUT /email/profiles/p1", {
        "name": "Renamed", "description": "", "smtp_server": "new.acme.example", "smtp_port": 587,
        "smtp_username": "vault", "from_email": "vault@acme.example", "from_name": "Acme", "is_default": False,
        "smtp_allow_insecure_tls": False}]]


def test_a_password_goes_with_the_server_shown_beside_it():
    """Someone pointed the profile at another server meanwhile: a password typed here is for the one on the form."""
    got = _node(_PROFILES + r"""
openEmailProfileModal(profile);
server['/email/profiles'].profiles[0] = Object.assign({}, profile, { smtp_server: 'other.example', smtp_port: 25,
    smtp_username: 'else', smtp_allow_insecure_tls: true, from_name: 'Acme' });
$('ep-password').value = 'typed here';
await saveEmailProfile();
server['/email/profiles'] = { profiles: [] };
openEmailProfileModal(profile); $('ep-name').value = 'Renamed'; await saveEmailProfile();
""", "{ body: bodies()[0], times: sent.length, last: $('email-profile-result').textContent + said.join('|') }")
    body = got["body"]
    assert (body["smtp_server"], body["smtp_port"], body["smtp_username"], body["smtp_allow_insecure_tls"],
            body["smtp_password"], body["from_name"]) == ("mail.acme.example", 587, "vault", False, "typed here",
                                                          "Acme")
    assert got["times"] == 1 and "This sending profile was deleted." in got["last"]


def test_a_template_keeps_what_someone_else_saved_since_it_was_opened():
    got = _node(r"""
const kept = { id: 'e1', name: 'Welcome', description: null, profile_id: null, subject: 'Hello',
               body_html: '<p>Hi</p>' };
server['/email/templates/e1'] = kept; server['/email/profiles'] = { profiles: [] };
server['/email/templates'] = { templates: [] };
server.write = () => ({ html: '' });
const saves = () => sent.filter((s) => s[0] === 'PUT /email/templates/e1').map((s) => s[1]);
await openTemplateEditor(kept);
await saveTemplate();                                                     // nothing changed
await openTemplateEditor(kept);
server['/email/templates/e1'] = Object.assign({}, kept, { body_html: '<p>Welcome</p>', profile_id: 'p9' });
$('et-subject').value = 'Hello there';
await saveTemplate();
""", "{ saves: saves(), said }")
    assert got == {"saves": [{"name": "Welcome", "description": None, "profile_id": "p9", "subject": "Hello there",
                              "body_html": "<p>Welcome</p>"}],
                   "said": ["info: Nothing was changed, so nothing was saved.", "ok: Template saved"]}


@pytest.mark.parametrize("path, opens, saves, more", [
    ("/email/templates/", "openTemplateEditor", "saveTemplate",
     {"description": None, "profile_id": None, "subject": "Hello", "body_html": "<p>Hi</p>"}),
    ("/email/profiles", "openEmailProfileModal", "saveEmailProfile",
     {k: v for k, v in PROFILE.items() if k not in ("id", "name")}),
])
def test_another_one_opened_during_a_save_is_neither_written_over_nor_closed(path, opens, saves, more):
    """A save reads what the server holds first. The next template's or profile's Edit, pressed meanwhile, used to take
    the first one's text."""
    single = path.endswith("/")
    got = _node(f"const more = {json.dumps(more)}, path = {json.dumps(path)}, single = {json.dumps(single)};" + r"""
const one = Object.assign({ id: 'a', name: 'First' }, more), two = Object.assign({ id: 'b', name: 'Second' }, more);
server['/email/profiles'] = { profiles: single ? [] : [one, two] };
server['/email/templates'] = { templates: [] };
if (single) { server[path + 'a'] = one; server[path + 'b'] = two; }
server.write = () => ({ html: '' });
const name = single ? 'et-name' : 'ep-name', id = () => (single ? _editingTemplateId : _editingEmailProfileId);
await OPENS(one);
$(name).value = 'First, renamed';
let go; hold[single ? path + 'a' : path] = new Promise((r) => { go = r; });
const saving = SAVES();
await settle();
const open = OPENS(two);
await settle();
go(); await saving; await open;
""".replace("OPENS", opens).replace("SAVES", saves),
                "{ wrote: sent.filter((s) => s[0].startsWith('PUT')).map((s) => [s[0], s[1].name]), open: id(), "
                "shown: $(name).value }")
    assert got == {"wrote": [[f"PUT {path.rstrip('/')}/a", "First, renamed"]], "open": "b", "shown": "Second"}


# ----------------------------------------------------------------------- the server: a field left out is left alone

ADMIN = SimpleNamespace(id=uuid.uuid4(), username="admin", role=RoleEnum.ADMIN)


@pytest.fixture
def db(monkeypatch):
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'settings.db'}")
        copies = sa.MetaData()
        for model in (User, AuditLog, SecondFactorAction):
            table = model.__table__.to_metadata(copies)
            for column in table.columns:
                if column.server_default is not None and "now()" in str(getattr(column.server_default, "arg", "")):
                    column.server_default = sa.schema.DefaultClause(sa.text("CURRENT_TIMESTAMP"))
        copies.create_all(engine)
        session = sessionmaker(bind=engine)()
        yield session
        session.close()
        engine.dispose()


REQUEST = SimpleNamespace(client=None, headers={}, state=SimpleNamespace())


@pytest.mark.parametrize("bulk", [True, False], ids=["the table", "one action"])
def test_an_action_with_no_row_yet_keeps_its_own_default_for_the_toggle_left_out(db, monkeypatch, bulk):
    """The table shows "Require OTP" on for it. Saving only "Require password" must not turn that off."""
    key = next(k for k, meta in ACTION_META.items() if meta["default_require_otp"] and k != "account.second_factor")
    off = next(k for k, meta in ACTION_META.items() if not meta["default_require_otp"] and k != "login")
    for k in (key, off):
        if bulk:
            save = inspect.unwrap(api.update_second_factor_actions_bulk)
            run_coroutine(save(body=api.SecondFactorActionsBulk(actions=[{"key": k, "require_password": True}]),
                               request=REQUEST, current_user=ADMIN, db=db))
        else:
            save = inspect.unwrap(api.update_second_factor_action)
            run_coroutine(save(key=k, body=api.SecondFactorActionToggle(require_password=True), request=REQUEST,
                               current_user=ADMIN, db=db))
    db.expire_all()
    rows = {r.key: (r.require_otp, r.require_password) for r in db.query(SecondFactorAction).all()}
    assert rows == {key: (True, True), off: (False, True)}
