"""A folder or a vault that somebody else deletes, moves away or takes from this person while it is on screen.

The open page asks for the files every few seconds. A folder that was gone was answered with an empty list, so it
stood there as an empty folder and people looked for their files; and the refusal of a vault that was gone was passed
over. The page now goes to where there is something to show and says in one sentence what happened. While a dialog is
open it says so and waits, so nothing typed in it is lost.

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
globalThis.window = globalThis.window || globalThis;
window.Dialogs = { top: () => (dialog ? {} : null) };
const saved = [];
globalThis.saveNavState = () => { saved.push(state.currentFolderId); };
const closed = [];
globalThis.closeVault = () => { closed.push(state.currentVault.id); stopVaultFileWatch(); state.currentVault = null; };
const gone = { folder: false, vault: 0, files: 0 };
const listed = [];
const files = globalThis.fetch;
globalThis.fetch = async (url, opts) => {
    if (!url.includes('/files')) {
        listed.push((opts.headers || {})['X-Access-Check'] ? 'asked' : 'opened');
        return gone.vault ? answer(gone.vault, { detail: 'refused' }) : answer(200, { id: VAULT, has_password: false });
    }
    listed.push(url.includes('folder_id=') ? 'folder' : 'top');
    if (gone.vault) return answer(gone.vault, { detail: 'refused' });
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
    closed: closed.slice(), said: said.slice(), toasts: toasts.map((t) => [t.text, t.stays]), waits: !!_leavingGone });
const settle = async () => { for (let i = 0; i < 20; i += 1) await Promise.resolve(); };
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
    then = {"folder": None, "path": 0, "open": True, "closed": [], "said": [], "toasts": [[FOLDER, True]],
            "waits": False}
    assert got["first"] == then and got["after"] == then
    assert got["listed"] == ["folder", "top", "top"]
    assert got["saved"] == [None], "a refresh would open the folder that is gone"


def test_a_folder_that_is_gone_when_it_is_opened_says_so_once():
    got = _node(SETTING + "gone.folder = true; await loadVaultFiles(); await settle(); out(now());")
    assert (got["folder"], got["said"], got["toasts"]) == (None, [], [[FOLDER, True]])


@pytest.mark.parametrize("status, said", [(404, DELETED), (403, TAKEN)])
def test_a_vault_that_is_gone_is_left(status, said):
    got = _node(SETTING + f"gone.vault = {status};" + """
    await tick(); await settle();
    const first = now();
    await tick(); await settle();
    out({ first, listed, after: now() });""")
    assert got["first"]["toasts"] == [[said, True]] and got["first"]["said"] == []
    assert len(got["first"]["closed"]) == 1 and got["first"]["open"] is False
    assert got["after"] == got["first"]
    assert got["listed"] == ["folder", "asked"], "asked as if somebody had opened the vault"


@pytest.mark.parametrize("status, said", [(404, DELETED), (403, TAKEN)])
def test_a_vault_that_is_gone_is_left_when_a_folder_is_opened(status, said):
    got = _node(SETTING + f"gone.vault = {status}; await loadVaultFiles(); await settle(); out(now());")
    assert (got["toasts"], got["said"], got["open"]) == ([[said, True]], [], False)


@pytest.mark.parametrize("what, waits, said", [
    ("gone.folder = true", FOLDER_WAITS, FOLDER),
    ("gone.vault = 404", DELETED + WAITS, DELETED),
    ("gone.vault = 403", TAKEN + WAITS, TAKEN),
])
def test_an_open_dialog_holds_the_page_back(what, waits, said):
    got = _node(SETTING + f"dialog = true; {what};" + """
    for (let i = 0; i < 4; i += 1) { await tick(); await settle(); }
    await loadVaultFiles(); await settle();                         // the dialog did something in the open vault
    const held = now();
    dialog = false;
    await tick(); await settle();
    out({ held, left: now() });""")
    assert got["held"] == {"folder": "in", "path": 1, "open": True, "closed": [], "said": [],
                           "toasts": [[waits, True]], "waits": True}
    assert got["left"]["waits"] is False and got["left"]["toasts"] == [[said, True]]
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
    assert (got["closed"], got["waits"], got["open"], got["toasts"]) == ([], False, True, [])


def test_files_that_are_refused_do_not_close_a_vault_that_may_be_opened():
    got = _node(SETTING + """
    gone.files = 403;
    await tick(); await settle();
    const quiet = now();
    await loadVaultFiles(); await settle();
    out({ quiet, pressed: now() });""")
    assert got["quiet"]["toasts"] == [] and got["quiet"]["said"] == [] and got["quiet"]["open"]
    assert got["pressed"]["said"] == ["Failed to load files: You may not see these files"]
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
    assert (got["toasts"], got["waits"], got["closed"]) == ([], False, [])
