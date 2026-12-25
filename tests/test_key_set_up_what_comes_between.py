"""The window that sets up an encryption key, and what comes while it works: a lock of the key, and an answer that was
asked for earlier (static/js/key-set-up.js, the SHIPPED file run under Node; the window, the vault and the key's own
flows are stand-ins that answer when the test says so).

  * A lock takes the passphrase out of the window. Work that was going on at that moment does not bring it back: the
    step of the recovery file asks for it again.
  * What the window has seen for itself, that the post-quantum key was made or cannot be made here, is not undone by an
    answer that was asked for before.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

HARNESS = """
const fs = require('fs'), vm = require('vm');
const settle = async () => { for (let i = 0; i < 40; i += 1) await new Promise((done) => setImmediate(done)); };
const later = () => { const it = {}; it.promise = new Promise((yes) => { it.yes = yes; }); return it; };
const drawn = [], timers = [], told = [];
let act = null;
const begun = { wait: { state: 'converted' } };      // a post-quantum key that is there and not finished
const flows = {
    mayChooseEarly: async () => false, status: async () => begun, setUp: async () => ({ state: 'active' }),
};
const nothing = () => {};
const page = {
    console, clearTimeout: nothing, setTimeout: (does, ms) => timers.push([does, ms]), window: {}, zkState: {},
    _zkIdleLockMinutes: 0, _zkSteps: () => (does) => does(),
    KeyWindow: {
        draw(view, heard) { act = heard; drawn.push({ at: view.at, form: view.form, parts: { ...view.parts } }); },
        wrong: nothing, empty: () => true, close: () => act({ press: 'close' }) },
    zkHybrid: () => flows, ZkHybridKeys: {}, zkHybridDay: (day) => day, zkHybridNote: nothing,
    zkHybridMakingBegins: nothing, zkHybridMakingEnds: nothing, isCodedCryptoError: () => false,
    zkPassphraseProblem: () => null, zkFetchPrivateEnvelope: async () => ({}),
    zkRegisterNewKeypair: async (passphrase) => passphrase, apiRequest: async () => ({ has_keypair: true }),
    eccLib: nothing, refreshEncryptionKeyStatus: nothing,
    showToast: text => told.push(text), showInfo: text => told.push(text), showError: text => told.push(text),
    showSuccess: text => told.push(text), showWarning: text => told.push(text),
    zkHybridRemindOfTheFile: () => told.push('a new file'),
};
vm.createContext(page);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), page);
const keys = page.window.KeySetUp;
const press = async (did) => { act(did); await settle(); };
const last = () => drawn[drawn.length - 1];
const patienceEnds = async () => { timers.filter(([, ms]) => ms === 3000).pop()[0](); await settle(); };
"""


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = f"{HARNESS}\n(async () => {{\n{body}\n}})();"
    done = subprocess.run([node, "-", str(ROOT / "static" / "js" / "key-set-up.js")], input=script,
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("lock, form", [("", "new"), ("keys.locked();", "export")], ids=["no lock", "locked"])
def test_a_lock_while_the_post_quantum_key_is_added_leaves_no_passphrase(lock, form):
    """"export" is the form of the file's step that asks for the passphrase, "new" the one that still has it.
    (mutation: a lock does not say that nothing may stay -> red.)"""
    out = _node(f"""
const made = later();
flows.setUp = () => made.promise;
keys.open({{ at: 'post-quantum' }}); await settle();
await press({{ press: 'main', current: 'secret' }});
{lock}
made.yes({{ state: 'active' }}); await settle();
console.log(JSON.stringify(last()));
""")
    assert (out["at"], out["form"]) == ("file", form)


FIRST_STEP = """
const made = later();
page.apiRequest = async () => ({ has_keypair: false });
page.zkRegisterNewKeypair = () => made.promise;
keys.open(); await settle();
await press({ press: 'main', new: 'secret', again: 'secret' });
"""


def test_a_lock_while_the_key_is_made_leaves_none_either_and_one_typed_after_it_is_kept():
    """The step after it asks, and what the person enters there serves for the file too. (mutation: nothing typed after
    a lock is kept -> red.)"""
    out = _node(FIRST_STEP + """
const first = last();
keys.locked();
made.yes('secret'); await settle();
const asks = last();
await press({ press: 'main', current: 'secret' });
console.log(JSON.stringify({ first, asks, file: last() }));
""")
    assert out["first"]["at"] == "passphrase"
    assert (out["asks"]["at"], out["asks"]["form"]) == ("post-quantum", "finish")
    assert (out["file"]["at"], out["file"]["form"]) == ("file", "new")


SECOND_TRY = """
let looks = 0, tries = 0;
const old = later();
flows.status = () => { looks += 1; return looks === 2 ? old.promise : Promise.resolve(begun); };
keys.open(); await settle();
flows.setUp = async () => { tries += 1; if (tries === 1) throw new TypeError('no answer'); return SECOND(); };
await press({ press: 'main', current: 'secret' });
await patienceEnds();
await press({ press: 'main', current: 'secret' });
const before = last().parts['post-quantum'];
old.yes(begun); await settle();
await press({ press: 'other' });
console.log(JSON.stringify({ before, looks, tries, end: last() }));
"""


@pytest.mark.parametrize("second, part", [
    ("() => ({ state: 'active' })", "done"),
    ("() => { throw Object.assign(new Error('not here'), { problem: 'cannotMake' }); }", "cannot"),
], ids=["made", "cannot be made here"])
def test_an_answer_from_before_does_not_undo_what_the_window_has_seen(second, part):
    """The first try got no answer, and neither did the look after it, in time. The second try went through; then the
    old answer came, and the last step said "begun" beside a button to finish what was there. (mutation: a look on its
    way still counts afterwards -> red.)"""
    out = _node(f"const SECOND = {second};" + SECOND_TRY)
    assert (out["looks"], out["tries"]) == (2, 2)
    assert out["before"] == part
    assert (out["end"]["at"], out["end"]["parts"]["post-quantum"]) == ("done", part)


NO_FILE = (" There is no recovery file yet. You can save one in the account menu at the top right, under Encryption "
           "key.")
SET_UP = "Your encryption key is set up. You can use zero-knowledge vaults now." + NO_FILE
BOTH = "Your encryption key and your post-quantum key are ready." + NO_FILE
TO_THE_CHOICE = """
flows.status = async () => ({ wait: { state: 'waiting' } }); flows.mayChooseEarly = async () => true;
made.yes('secret'); await settle();
"""


@pytest.mark.parametrize("does, says", [
    ("page.KeyWindow.close(); made.yes('secret'); await settle();", [SET_UP]),
    (TO_THE_CHOICE + "page.KeyWindow.close(); await settle();", [SET_UP]),
    (TO_THE_CHOICE + """const added = later(); flows.chooseEarly = async () => {}; flows.setUp = () => added.promise;
        await press({ press: 'main', choice: 'now' }); page.KeyWindow.close(); added.yes({ state: 'active' });
        await settle();""", [BOTH]),
    (TO_THE_CHOICE + "await press({ press: 'main', choice: 'later' }); page.KeyWindow.close(); await settle();", []),
    (TO_THE_CHOICE + """await press({ press: 'main', choice: 'later' }); await press({ press: 'other' });
        await press({ press: 'main' });""", []),
], ids=["the first step at work", "the second step", "the second step at work", "the file's step", "the last step"])
def test_whoever_closes_the_window_before_the_file_hears_once_that_there_is_none(does, says):
    """At the file's step and in the last one the window has said so itself. (mutations: nothing said at the close, or
    said a second time -> red.)"""
    assert _node(FIRST_STEP + does + "console.log(JSON.stringify(told));") == says


def test_somebody_who_has_a_key_already_is_not_told_so():
    """Whether they saved a file is not known here."""
    assert _node("keys.open(); await settle(); page.KeyWindow.close(); await settle();"
                 "console.log(JSON.stringify(told));") == []


@pytest.mark.parametrize("then, part", [("", "given"), ("""
await press({ press: 'part', part: 'post-quantum' }); await press({ press: 'main', choice: 'now' });
await press({ press: 'main', current: 'secret' }); await press({ press: 'other' });""", "old")],
                         ids=["as it is", "a post-quantum key after it"])
def test_a_file_nobody_has_said_to_be_safe_is_one_that_was_given(then, part):
    """The page gave it a moment ago. (mutations: "unknown" for it, or a file from before a post-quantum key is not old
    -> red.)"""
    assert _node(FIRST_STEP + """
Object.assign(page, { Blob: class {}, URL: { createObjectURL: () => '', revokeObjectURL: nothing }, document: {
    createElement: () => ({ click: nothing, remove: nothing }), body: { appendChild: nothing } },
    zkExportRecoveryKey: async () => ({ text: '{}', fingerprint: 'abc', saved: null }) });
""" + TO_THE_CHOICE + """flows.chooseEarly = async () => {};
await press({ press: 'main', choice: 'later' });
await press({ press: 'main', new: 'another', again: 'another' });
await press({ press: 'later' });
""" + then + "console.log(JSON.stringify(last().parts.file));") == part
