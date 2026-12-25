"""The window that sets up an encryption key, and what comes while it works: a lock of the key, and an answer that was
asked for earlier (static/js/key-set-up.js, the SHIPPED file run under Node; the window, the vault and the key's own
flows are stand-ins that answer when the test says so).

  * A lock takes the passphrase out of the window. Work that was going on at that moment does not bring it back: the
    step of the recovery file asks for it again.
  * What the window has seen for itself, that the post-quantum key was made or cannot be made here, is not undone by an
    answer that was asked for before.
  * The vault's idle lock counts from an unlocked key. Where none is, the window locks itself after the same time.
  * Whoever waits for a person who has closed the window is let go, with everything they hold.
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
        draw(view, heard) {
            act = heard;
            drawn.push({ at: view.at, form: view.form, parts: { ...view.parts }, says: view.says && view.says.text });
        },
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
const nobodyIsThere = async () => { timers.filter(([, ms]) => ms === 60000).pop()[0](); await settle(); };
"""


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = f"{HARNESS}\n(async () => {{\n{body}\n}})();"
    done = subprocess.run([node, "--expose-gc", "-", str(ROOT / "static" / "js" / "key-set-up.js")], input=script,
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


LOCKED = "Your encryption key was locked. Enter your passphrase to go on."


@pytest.mark.parametrize("typed", ["true", "false"], ids=["something typed", "nothing typed"])
@pytest.mark.parametrize("unlocked, form, says", [
    ("", "export", LOCKED), ("page.zkState.privateKey = {};", "new", None),
], ids=["no key unlocked", "a key unlocked"])
def test_a_window_nobody_is_at_keeps_no_passphrase_over_the_idle_lock(typed, unlocked, form, says):
    """The post-quantum key was finished with the passphrase, and nobody has unlocked the key in this page: the vault's
    own idle lock has nothing to lock. Whoever sat down there got the recovery file under a passphrase of their own.
    Where a key is unlocked that lock counts, and calls the window. (mutations: only what is typed goes, or the window
    locks beside an unlocked key -> red.)"""
    out = _node(f"""
page._zkIdleLockMinutes = 1; page.KeyWindow.empty = () => {typed};
keys.open({{ at: 'post-quantum' }}); await settle();
await press({{ press: 'main', current: 'secret' }});
const before = last();
{unlocked}
await nobodyIsThere();
console.log(JSON.stringify([before, last()]));
""")
    assert (out[0]["at"], out[0]["form"]) == ("file", "new"), "the window had it"
    assert (out[1]["at"], out[1]["form"], out[1].get("says")) == ("file", form, says)


def test_nor_does_work_that_goes_on_at_that_time_bring_it_back():
    """(mutation: the time does not count while work goes on -> red.)"""
    out = _node("""
const made = later();
page._zkIdleLockMinutes = 1;
flows.setUp = () => made.promise;
keys.open({ at: 'post-quantum' }); await settle();
await press({ press: 'main', current: 'secret' });
await nobodyIsThere();
made.yes({ state: 'active' }); await settle();
console.log(JSON.stringify(last()));
""")
    assert (out["at"], out["form"]) == ("file", "export")


@pytest.mark.parametrize("lock, form", [("", "new"), ("keys.locked();", "finish"),
                                        ("page._zkIdleLockMinutes = 1; act({ press: 'here' }); await nobodyIsThere();",
                                         "finish")], ids=["no lock", "locked", "nobody there"])
def test_a_passphrase_of_a_try_before_a_lock_is_asked_for_again(lock, form):
    """The key was made with the first one, which nobody could see at once. Whoever presses the button after the lock
    has typed another. (mutation: a lock forgets the tries -> red.)"""
    out = _node("""
let tries = 0;
page.apiRequest = async () => ({ has_keypair: false });
page.zkRegisterNewKeypair = async (passphrase, sent) => {
    tries += 1;
    if (tries > 1) return 'first';
    sent.push({ pass: passphrase });
    throw new TypeError('no answer');
};
flows.setUp = () => new Promise(() => {});
keys.open(); await settle();
await press({ press: 'main', new: 'first', again: 'first' });
""" + lock + """
await press({ press: 'main', new: 'second', again: 'second' });
console.log(JSON.stringify(last()));
""")
    assert out["at"] == "post-quantum" and out["form"] == ("working" if form == "new" else form)


def test_whoever_waited_for_a_closed_window_is_let_go_with_all_they_hold():
    """A step that waits for an answer nobody will give held both passphrases and the private key for as long as the
    page was open. (mutation: all of them wait for one promise that is kept -> red.)"""
    out = _node("""
const made = later(), kept = {};
const weigh = (name, it) => { kept[name] = new WeakRef(it); return it; };
page.zkExportRecoveryKey = () => made.promise;
Object.assign(page, { Blob: class {}, URL: { createObjectURL: () => '', revokeObjectURL: nothing }, document: {
    createElement: () => ({ click: nothing, remove: nothing }), body: { appendChild: nothing } } });
keys.open({ at: 'file' }); await settle();
await press(weigh('typed', { press: 'main', current: 'secret', new: 'another', again: 'another' }));
page.KeyWindow.close(); await settle();
made.yes(weigh('file', { text: '{}', fingerprint: 'abc', saved: weigh('the key', async () => {}) }));
made.promise = made.yes = null; page.zkExportRecoveryKey = nothing;
await settle();
for (let i = 0; i < 5; i += 1) { await settle(); gc(); }
console.log(JSON.stringify(Object.entries(kept).filter(([, it]) => it.deref()).map(([name]) => name)));
""")
    assert out == []


@pytest.mark.parametrize("lock", ["keys.locked();", "await nobodyIsThere();"], ids=["locked", "nobody there"])
def test_a_lock_takes_the_key_from_the_question_about_the_file_too(lock):
    """The vault's note that the file is safe is signed with the private key, which waited in the window, beside the
    passphrases, for as long as nobody answered. The question stays, says what no longer goes, and can be answered.
    (mutations: a lock leaves the note, the page keeps it a second time, or the question says nothing -> red.)"""
    out = _node("""
const kept = [], notes = [];
page._zkIdleLockMinutes = 1;
Object.assign(page, { Blob: class {}, URL: { createObjectURL: () => '', revokeObjectURL: nothing }, document: {
    createElement: () => ({ click: nothing, remove: nothing }), body: { appendChild: nothing } } });
page.zkExportRecoveryKey = async () => {
    const saved = async () => { notes.push('sent'); };
    kept.push(new WeakRef(saved));
    return { text: '{}', fingerprint: 'abc', saved };
};
keys.open({ at: 'file' }); await settle();
await press({ press: 'main', current: 'secret', new: 'another', again: 'another' });
const before = [last(), !!kept[0].deref()];
""" + lock + """
for (let i = 0; i < 5; i += 1) { await settle(); gc(); }
const after = [last(), !!kept[0].deref()];
await press({ press: 'main' });
console.log(JSON.stringify([before, after, last(), notes]));
""")
    (asked, held), (still, holds), end, notes = out
    assert (asked["form"], asked.get("says"), held) == ("saved", None, True)
    assert (still["form"], holds) == ("saved", False)
    assert still["says"] == ("Your encryption key was locked. The file is good, but DockVault can no longer note that "
                             "you saved it. To have that noted, save a new one later: in the account menu at the top "
                             "right, under Encryption key.")
    assert (end["at"], end["parts"]["file"], notes) == ("done", "done", [])


def test_a_page_in_place_of_the_vaults_answer_is_not_no_key():
    """(mutation: whatever does not say that there is a key says that there is none -> red.)"""
    out = _node("""
page.apiRequest = async () => undefined;
keys.open(); await settle();
console.log(JSON.stringify([drawn.length, told]));
""")
    assert out == [0, ["DockVault could not look up your encryption key. The vault did not answer."]]


SECOND_TRY = """
let looks = 0, tries = 0;
const old = later();
flows.status = () => { looks += 1; return looks === 2 ? old.promise : Promise.resolve(begun); };
keys.open(); await settle();
flows.setUp = async () => { tries += 1; if (tries === 1) throw new TypeError('no answer'); return SECOND(); };
await press({ press: 'main', current: 'secret' });
await patienceEnds();
const unsure = last();
await press({ press: 'main' });
await press({ press: 'main', current: 'secret' });
const before = last().parts['post-quantum'];
old.yes(begun); await settle();
await press({ press: 'other' });
console.log(JSON.stringify({ unsure, before, looks, tries, end: last() }));
"""


@pytest.mark.parametrize("second, part", [
    ("() => ({ state: 'active' })", "done"),
    ("() => { throw Object.assign(new Error('not here'), { problem: 'cannotMake' }); }", "cannot"),
], ids=["made", "cannot be made here"])
def test_an_answer_from_before_does_not_undo_what_the_window_has_seen(second, part):
    """The first try got no answer, and neither did the look after it, in time. At the next press the window looked
    again, and the second try went through; then the old answer came, and the last step said "begun" beside a button to
    finish what was there. (mutation: a look on its way still counts afterwards -> red.)"""
    out = _node(f"const SECOND = {second};" + SECOND_TRY)
    assert (out["unsure"]["form"], out["unsure"]["parts"]["post-quantum"]) == ("again", "unsure")
    assert (out["looks"], out["tries"]) == (3, 2)
    assert out["before"] == part
    assert (out["end"]["at"], out["end"]["parts"]["post-quantum"]) == ("done", part)


def test_an_answer_that_comes_while_the_window_says_not_known_does_not_go_on_without_a_passphrase():
    """It says that the key was begun. The press still looks first, and then the passphrase is asked for.
    (mutation: go by what is known at the press -> red.)"""
    out = _node("""
let looks = 0;
const old = later(), given = [];
flows.status = () => { looks += 1; return looks === 2 ? old.promise : Promise.resolve(begun); };
flows.setUp = async (passphrase) => { given.push(passphrase); throw new TypeError('no answer'); };
keys.open(); await settle();
await press({ press: 'main', current: 'secret' });
await patienceEnds();
old.yes(begun); await settle();
await press({ press: 'main' });
console.log(JSON.stringify([looks, given, last().form]));
""")
    assert out == [3, ["secret"], "finish"]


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


def test_closed_while_it_works_and_opened_again_it_asks_for_the_passphrase():
    """The person closed the window while the post-quantum key was being added, and somebody opens it again before that
    ends: the passphrase went with the closing, and the file's step asks for it. (mutation: closing forgets nothing ->
    red.)"""
    out = _node("""
const made = later();
flows.setUp = () => made.promise;
keys.open({ at: 'post-quantum' }); await settle();
await press({ press: 'main', current: 'secret' });
await press({ press: 'close' });
keys.open(); await settle();
made.yes({ state: 'active' }); await settle();
console.log(JSON.stringify(last()));
""")
    assert (out["at"], out["form"]) == ("file", "export")


def test_a_page_of_something_in_between_is_not_no_key_either():
    """It comes back as the browser got it, not as nothing. (mutation: whatever answers without ``has_keypair`` says
    that there is none -> red.)"""
    out = _node("""
page.apiRequest = async () => ({ ok: true, status: 200, text: async () => '<html>Sign in</html>' });
keys.open(); await settle();
console.log(JSON.stringify([drawn.length, told]));
""")
    assert out == [0, ["DockVault could not look up your encryption key. The vault did not answer."]]
