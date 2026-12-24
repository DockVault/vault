"""A folder or a vault that somebody else deletes, moves away or takes from this person while it is on screen.

The open page asks for the files every few seconds. A folder that was gone was answered with an empty list, so it
stood there as an empty folder and people looked for their files; and the refusal of a vault that was gone was passed
over. The page now goes to where there is something to show and says in one sentence what happened, in a line above
what it shows, which covers nothing and goes with the page. While a dialog is open it says so in the dialog and waits,
so nothing typed in it is lost.

A vault is left only when the vault itself says that it is gone, and says it twice: what stands in front of it while it
is restarted or updated answers with a 404 of its own, and nobody lost anything then.

The page's own code (static/js/app.js) runs in Node with stand-ins. The same in a browser, against a running vault:
test_ui_what_is_gone_leaves_the_page.py. What the server answers: test_api_a_folder_that_is_gone.py.
"""
import pytest

from test_a_changed_vault_password import _node

pytestmark = pytest.mark.unit

FOLDER = "This folder was deleted or moved, so you are back at the top of the vault."
FOLDER_WAITS = "This folder was deleted or moved. When you close this window you go back to the top of the vault."
DELETED = "The vault you had open was deleted."
TAKEN = "You no longer have access to the vault you had open."
WAITS = " It closes when you close this window."

# The vault open in the folder "in", and what the server says of either from then on. ``dialog``: whether one is open.
SETTING = r"""
let dialog = false;
const modal = el('div', 'a-dialog', document.body);
const content = el('div', 'a-dialog-content', modal); content.className = 'modal-content';
el('div', 'a-dialog-head', content).className = 'modal-header';
const second = el('div', 'another-dialog', document.body);
globalThis.window = globalThis.window || globalThis;
window.Dialogs = { top: () => (dialog === 'second' ? second : dialog ? modal : null) };
const saved = [];
globalThis.saveNavState = () => { saved.push(state.currentFolderId); };
const closed = [];
globalThis.closeVault = () => { closed.push(state.currentVault.id); stopVaultFileWatch(); state.currentVault = null; };
// ``vault``: what every question about the vault gets; ``says``: the body of it; ``answers``: one answer each, first
// of all, for the questions that are asked in a row.
const gone = { folder: false, vault: 0, files: 0, says: { detail: 'refused' }, answers: [] };
const listed = [];
const files = globalThis.fetch;
globalThis.fetch = async (url, opts) => {
    if (!url.includes('/files')) {
        listed.push((opts.headers || {})['X-Access-Check'] ? 'asked' : 'opened');
        const status = gone.answers.length ? gone.answers.shift() : gone.vault;
        return status ? answer(status, gone.says) : answer(200, { id: VAULT, has_password: false });
    }
    listed.push(url.includes('folder_id=') ? 'folder' : 'top');
    if (gone.vault) return answer(gone.vault, gone.says);
    if (gone.files) return answer(gone.files, { detail: 'You may not see these files' });
    if (gone.folder && url.includes('folder_id=in')) {
        return answer(404, { detail: 'Folder not found', reason: 'folder_gone' });
    }
    return files(url, opts);
};
server.password = null;
await open(null);
state.currentFolderId = 'in';
state.currentPath = [{ id: 'in', name: 'Plans' }];
await loadVaultFiles();
listed.length = 0;
const now = () => ({ folder: state.currentFolderId, path: state.currentPath.length, open: !!state.currentVault,
    closed: closed.slice(), said: said.slice(), lines: lines(), waits: !!_leavingGone });
const settle = async () => { for (let i = 0; i < 60; i += 1) await Promise.resolve(); };
"""


def test_a_gone_folder_is_answered_in_a_text_with_the_reason_beside_it():
    """A page of an earlier release, the desktop app's own copy among them, looks into ``detail`` as text: given an
    object, it stopped with an error of its own and stayed in the folder. Mutation: the reason inside the detail."""
    import json
    import uuid

    from _async_run import run_coroutine
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from app.api import api_server as api
    with pytest.raises(api.HTTPException) as refused:
        api._listed_folder(None, None, uuid.uuid4(), "not-an-id")
    answer = run_coroutine(api._http_exception_handler(None, refused.value))
    assert (answer.status_code, json.loads(answer.body)) == (404, {"detail": "Folder not found",
                                                                  "reason": "folder_gone"})


def test_a_folder_that_is_gone_gives_way_to_the_top_of_the_vault():
    got = _node(SETTING + """
    gone.folder = true;
    await tick(); await settle();
    const first = now();
    await tick(); await settle();
    out({ first, listed, saved, after: now() });""")
    then = {"folder": None, "path": 0, "open": True, "closed": [], "said": [], "lines": [FOLDER], "waits": False}
    assert got["first"] == then and got["after"] == then
    assert got["listed"] == ["folder", "top", "top"]
    assert got["saved"] == [None], "a refresh would open the folder that is gone"


def test_a_folder_that_is_gone_when_it_is_opened_says_so_once():
    got = _node(SETTING + "gone.folder = true; await loadVaultFiles(); await settle(); out(now());")
    assert (got["folder"], got["said"], got["lines"]) == (None, [], [FOLDER])


@pytest.mark.parametrize("status, said", [(404, DELETED), (403, TAKEN)])
def test_a_vault_that_is_gone_is_left(status, said):
    got = _node(SETTING + f"gone.vault = {status};" + """
    await tick(); await settle();
    const first = now();
    await tick(); await settle();
    out({ first, listed, after: now(), waited });""")
    assert got["first"]["lines"] == [said] and got["first"]["said"] == []
    assert len(got["first"]["closed"]) == 1 and got["first"]["open"] is False
    assert got["after"] == got["first"]
    assert got["listed"] == ["folder", "asked", "asked"], "asked as if somebody had opened the vault"
    assert got["waited"] == [2000], "both questions in one moment: a proxy that is restarted answers both"


@pytest.mark.parametrize("status, said", [(404, DELETED), (403, TAKEN)])
def test_a_vault_that_is_gone_is_left_when_a_folder_is_opened(status, said):
    got = _node(SETTING + f"gone.vault = {status}; await loadVaultFiles(); await settle(); out(now());")
    assert (got["lines"], got["said"], got["open"]) == ([said], [], False)


@pytest.mark.parametrize("what, waits, said", [
    ("gone.folder = true", FOLDER_WAITS, FOLDER),
    ("gone.vault = 404", DELETED + WAITS, DELETED),
    ("gone.vault = 403", TAKEN + WAITS, TAKEN),
])
def test_an_open_dialog_holds_the_page_back(what, waits, said):
    got = _node(SETTING + f"dialog = true; {what};" + """
    await tick(); await settle();
    const atOnce = lines(modal);
    for (let i = 0; i < 3; i += 1) { await tick(); await settle(); }
    await loadVaultFiles(); await settle();                         // the dialog did something in the open vault
    const held = { ...now(), inside: lines(modal) };
    dialog = false;
    await tick(); await settle();
    out({ atOnce, held, left: now(), inPage: lines(page) });""")
    assert got["atOnce"] == [waits], "said on the page under the dialog first"
    assert got["held"] == {"folder": "in", "path": 1, "open": True, "closed": [], "said": [],
                           "lines": [waits], "inside": [waits], "waits": True}
    assert got["left"]["waits"] is False and got["left"]["lines"] == got["inPage"] == [said]
    if said == FOLDER:
        assert (got["left"]["folder"], got["left"]["open"]) == (None, True)
    else:
        assert len(got["left"]["closed"]) == 1


def test_a_vault_left_by_hand_meanwhile_is_not_left_twice():
    got = _node(SETTING + """
    dialog = true; gone.vault = 404;
    await tick(); await settle();
    state.currentVault = { id: OTHER, name: 'Another' };
    await tick(); await settle();
    out(now());""")
    assert (got["closed"], got["waits"], got["open"], got["lines"]) == ([], False, True, [])


def test_files_that_are_refused_do_not_close_a_vault_that_may_be_opened():
    got = _node(SETTING + """
    gone.files = 403;
    await tick(); await settle();
    const quiet = now();
    await loadVaultFiles(); await settle();
    out({ quiet, pressed: now() });""")
    assert got["quiet"]["lines"] == [] and got["quiet"]["said"] == [] and got["quiet"]["open"]
    assert got["pressed"]["said"] == ["The files could not be loaded. You may not see these files"]
    assert got["pressed"]["open"] and got["pressed"]["folder"] == "in"


def test_a_sign_out_takes_the_sentence_and_the_wait_with_it():
    got = _node(SETTING + """
    dialog = true; gone.vault = 404;
    await tick(); await settle();
    forgetWhatIsGone();
    state.currentVault = null;                                      // as logout() leaves it
    dialog = false;
    await tick(); await settle();
    out(now());""")
    assert (got["lines"], got["waits"], got["closed"]) == ([], False, [])


# ---- what stands in front of the vault answers in its place -----------------------------------------------------

@pytest.mark.parametrize("status, says", [
    (404, "null"), (404, "{ detail: 'Not Found' }"), (404, "{ message: 'no route' }"),
    (404, "{ detail: { code: 'no_route' } }"), (403, "{ error: 'forbidden' }"),
])
def test_an_answer_that_is_not_the_vaults_own_closes_nothing(status, says):
    got = _node(SETTING + f"gone.vault = {status}; gone.says = {says};" + """
    for (let i = 0; i < 3; i += 1) { await tick(); await settle(); }
    out({ ...now(), listed });""")
    assert (got["open"], got["folder"], got["lines"], got["closed"]) == (True, "in", [], [])
    assert got["listed"] == ["folder", "asked"] * 3, "one question is enough where the answer is not the vault's"


def test_a_page_that_is_no_json_closes_nothing():
    got = _node(SETTING + """
    const real = globalThis.fetch;
    globalThis.fetch = async (url, opts) => ({ ...await real(url, opts), status: 404, ok: false,
        json: async () => { throw new SyntaxError('<html>'); } });
    await askOpenVault(VAULT, () => true).then((status) => out({ status, ...now() }));""")
    assert got["status"] == 0 and got["open"] is True and got["lines"] == []


@pytest.mark.parametrize("answers", ["[404, 0]", "[404, 502]", "[0, 404]"])
def test_a_vault_that_is_back_at_the_second_question_stays_open(answers):
    got = _node(SETTING + f"gone.files = 404; gone.answers = {answers};" + """
    await tick(); await settle();
    out(now());""")
    assert (got["open"], got["folder"], got["lines"], got["closed"]) == (True, "in", [], [])


def test_two_that_ask_at_the_same_moment_share_one_question():
    got = _node(SETTING + """
    gone.vault = 404;
    listed.length = 0;
    const both = await Promise.all([leaveVaultIfGone(VAULT), leaveVaultIfGone(VAULT)]);
    out({ both, listed, ...now() });""")
    assert got["both"] == [True, True] and got["listed"] == ["asked", "asked"]
    assert got["closed"] == ["11111111-2222-3333-4444-555555555555"] and got["lines"] == [DELETED]


# ---- the line that says it ------------------------------------------------------------------------------------------

def test_the_line_goes_when_it_is_closed_and_when_a_folder_is_entered():
    got = _node(SETTING + """
    gone.folder = true;
    await tick(); await settle();
    const line = page.children[0];
    const drawn = { first: line.className, says: line.getAttribute('role'),
                    close: line.children[1].getAttribute('aria-label') };
    line.children[1].click();
    const afterClose = lines();
    state.currentFolderId = 'in'; await loadVaultFiles(); await settle();
    const again = lines();
    await loadVaultFiles(); await settle();                          // the top, drawn once more: the line is about it
    const top = lines();
    state.currentFolderId = 'other'; await loadVaultFiles(); await settle();
    out({ drawn, afterClose, again, top, entered: lines() });""")
    assert got["drawn"] == {"first": "alert alert-warning gone-line", "says": "alert", "close": "Close this message"}
    assert got["afterClose"] == [] and got["entered"] == []
    assert got["again"] == got["top"] == [FOLDER]


def test_a_dialog_over_the_dialog_gets_the_line():
    got = _node(SETTING + """
    dialog = true; gone.vault = 404;
    await tick(); await settle();
    dialog = 'second';
    await tick(); await settle();
    out({ first: lines(modal), second: lines(second), waits: !!_leavingGone });""")
    assert got == {"first": [], "second": [DELETED + WAITS], "waits": True}
