"""Which folder the page shows, when answers come late, in the wrong order, or not at all (static/js/app.js, run in Node
with stand-ins). What is put into a folder goes into the one on the screen, so the list, the path and the open folder
must be one folder's at every moment, or the page must know that they are not (listedHere)."""
import pytest

from test_a_changed_vault_password import _node

pytestmark = pytest.mark.unit

FOLDERS = """
    // Every list is answered by hand: asked[k] is the k-th request's folder and its answer.
    server.password = null; await open(null); drawn = null; state.listed = null;
    const asked = [];
    globalThis.fetch = (url) => new Promise((done) => asked.push({
        folder: (/folder_id=(.*)/.exec(url) || [])[1] || null,
        gives: (...names) => done(answer(200, { items: names.map((n) => ({ id: n, type: 'file', name: n })) })),
        refuses: (status, detail) => done(answer(status, { detail })) }));
    const goes = (id, path) => { state.currentFolderId = id; state.currentPath = path; return loadVaultFiles(); };
    const settled = async () => { for (let i = 0; i < 40; i += 1) await null; };
    const now = () => ({ drawn, folder: state.currentFolderId, path: state.currentPath.map((p) => p.name),
        here: listedHere(), said: said.splice(0) });
    const PLANS = [{ id: 'P', name: 'Plans' }];
"""
TOP = {"drawn": ["at the top"], "folder": None, "path": [], "here": True, "said": []}


def test_an_answer_for_a_folder_that_is_not_open_any_more_changes_nothing():
    got = _node(FOLDERS + """
    const results = {};
    for (const how of ['given', 'refused', 'given, names opened late']) {
        let opened = null; const sealed = [];
        isZkVault = () => how.includes('late');
        globalThis.zkDecryptListingNames = (items) => (items.some((i) => i.name === 'a plan')
            ? new Promise((done) => { opened = done; }) : null);
        globalThis.zkSealLegacyNames = (vault, items) => sealed.push(items.map((i) => i.name));
        asked.length = 0;
        const plans = goes('P', PLANS); await settled();
        if (how.includes('late')) { asked[0].gives('a plan'); await settled(); }
        const top = goes(null, []); await settled(); asked[1].gives('at the top'); await top;
        if (how === 'refused') asked[0].refuses(500, 'no');
        else if (how === 'given') asked[0].gives('a plan'); else opened();
        await plans; results[how] = { ...now(), sealed };
    }
    out(results);""")
    # (mutations: the answer drawn; the refusal said, and the folder left -> red.)
    assert got == {"given": {**TOP, "sealed": []}, "refused": {**TOP, "sealed": []},
                   "given, names opened late": {**TOP, "sealed": [["at the top"]]}}


def test_an_older_answer_is_not_drawn_over_a_later_one_of_the_same_folder():
    got = _node(FOLDERS + """
    const first = goes(null, []), second = loadVaultFiles(); await settled();
    asked[1].gives('at the top'); await second;
    asked[0].gives('since deleted'); await first; out(now());""")
    assert got == TOP


def test_the_late_list_of_another_vault_is_not_this_ones():
    got = _node(FOLDERS + """
    const first = goes(null, []); await settled();
    state.currentVault = { ...state.currentVault, id: OTHER }; const second = loadVaultFiles(); await settled();
    asked[0].gives('of the first vault'); await first; const early = now();
    asked[1].gives('at the top'); await second; out([early, now()]);""")
    assert got == [{**TOP, "drawn": None, "here": False}, TOP]


def test_a_folder_that_is_refused_leaves_the_one_before_open():
    got = _node(FOLDERS + """
    const top = goes(null, []); await settled(); asked[0].gives('at the top'); await top;
    const plans = goes('P', PLANS); await settled(); const meanwhile = now();
    asked[1].refuses(500, 'no'); await plans; const refused = now();
    // Opened again after the vault was left: there is no folder before, and none is spoken of.
    state.unlockedVaultId = null; const again = goes('P', PLANS); await settled();
    asked[2].refuses(500, 'no'); await again;
    out({ meanwhile, refused, again: now().said });""")
    assert got["meanwhile"] == {**TOP, "folder": "P", "path": ["Plans"], "here": False}
    said = got["refused"].pop("said")
    assert {**got["refused"], "said": []} == TOP and len(said) == 1 and "still in the one before" in said[0], got
    assert len(got["again"]) == 1 and "before" not in got["again"][0], got["again"]


def test_the_list_is_the_open_folders_only_when_vault_folder_and_files_are_the_ones_listed():
    got = _node(FOLDERS + """
    const top = goes(null, []); await settled(); asked[0].gives('at the top'); await top;
    const was = { currentVault: state.currentVault, currentFolderId: null, currentFiles: state.currentFiles };
    const but = (change) => { Object.assign(state, was, change); return listedHere(); };
    out([but({}), but({ currentVault: { id: OTHER } }), but({ currentVault: null }), but({ currentFolderId: 'P' }),
         but({ currentFiles: [] })]);""")
    assert got == [True, False, False, False, False]
