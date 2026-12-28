"""The share dialog after the server refuses what it showed, run as shipped.

The dialog's section of ``static/js/app.js`` (from ``const _shareCreate = {`` to the end of ``submitCreateShare``) runs
under Node against a small stand-in page. When the server refuses a share with 409 because the tag changed while the
dialog was open (it stopped allowing view-only shares), the dialog reads the tags again and keeps what the maker
picked wherever the tag still offers it: the tag, who to share with, the people or departments, and the maker's own
view-only choice. It says what changed: that a share made now can be downloaded when view-only went away. Pressing
Create share again then sends what the dialog shows. The live counterpart is in tests/test_ui_view_only_preview.py.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")

CHANGED = "This tag changed while the dialog was open. Check the share's settings and press Create share again."
TAG_GONE = "That tag is no longer available. Pick a tag and press Create share again."
AUDIENCE_GONE = ("This tag no longer allows sharing with the people you picked. "
                 "Pick who to share with and press Create share again.")
VIEW_ONLY_GONE = ("This tag no longer allows view-only shares, so a share made now can be downloaded. "
                  "Check the share's settings and press Create share again.")
BOTH_GONE = ("This tag no longer allows view-only shares or sharing with the people you picked, so a share made now "
             "can be downloaded. Pick who to share with and press Create share again.")


def _section() -> str:
    start = APP.index("const _shareCreate = {")
    head = APP.index("async function submitCreateShare() {", start)
    return APP[start:APP.index("\n}\n", head) + 3]


PAGE = r"""
class El {
    constructor(id, tag) { this.id = id; this.tagName = tag; this.style = { display: '' }; this.children = [];
        this.textContent = ''; this.disabled = false; this.checked = false; this._value = undefined; this.type = '';
        this.classList = { add() {}, remove() {}, toggle() {} }; this.listeners = {}; }
    addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
    replaceChildren(...c) { this.children = c; if (this.tagName === 'select') this._value = c.length ? c[0].value : ''; }
    appendChild(c) { this.children.push(c); }
    setAttribute() {}
    get options() { return this.children; }
    get value() {
        if (this.tagName === 'option') return this._value !== undefined ? this._value : this.textContent;
        return this._value === undefined ? '' : this._value;
    }
    set value(v) {
        if (this.tagName === 'select') this._value = this.children.some(o => o.value === v) ? v : '';
        else this._value = v;
    }
}
const els = {};
const SELECTS = new Set(['share-tag-select', 'share-audience-select']);
const document = { getElementById(id) { if (!els[id]) els[id] = new El(id, SELECTS.has(id) ? 'select' : 'div'); return els[id]; } };
function _el(tag, cls, text) { const e = new El(null, tag); if (text != null) e.textContent = text; return e; }
function _svgIcon() { return new El(null, 'svg'); }
let deptPickerDrawn = null;   // the departments the picker was last drawn with
let offered = null;           // those it offered, and what it says where there are none
const NO_DEPARTMENTS_YET = 'none exist';
function _renderGroupPickerInto(hostId, get, set, empty, again, add, remove, from) {
    deptPickerDrawn = get().slice();
    offered = { names: from.groups.map(g => g.name), none: from.none };
}
let notLoaded = null;         // what is said where the departments could not be read, and how it is asked again
function listNotLoaded(text, error, again) { notLoaded = { text, again }; return _el('div', '', text); }
// The search for people and the chips of those chosen have tests of their own (tests/test_ui_people_search.py).
const People = { search: () => ({ clear() {}, look() {}, marks() {} }),
                 picked: (p) => _el('span', '', (p && p.username) || '') };
function openModal() {}
const Dialogs = { hasEdits: () => false, retake() {}, unsaved() {} };
const toasts = [];            // each toast shown: [sentence, kind]
function showToast(m, k) { toasts.push([m, k]); }
let currentUser = { id: 'me', role: 'user' };
let own = [];                 // the departments of whoever shares, or null where they could not be read
let every = [];               // what GET /groups answers (an Error to fail)
let everyAsked = 0;
let groupsGate = null;        // a promise the next department-list read waits on
let groupsAsked = null;       // resolved when the department list is asked for
async function callerDepartments() {
    if (groupsAsked) { const a = groupsAsked; groupsAsked = null; a(); }
    if (groupsGate) { const g = groupsGate; groupsGate = null; await g; }
    return own;
}
const state = { currentVault: { id: 'v1', name: 'V', type: 'standard' } };
const navigator = { clipboard: { writeText: async () => {} } };
let policyAnswer = null;      // what GET /share-policy answers next (an Error to fail)
let shareAnswers = [];        // what each POST /shares answers, in order (an object with status to refuse)
let policyReads = 0;
let policyGate = null;        // a promise the next /share-policy waits on
let policyAsked = null;       // resolved when /share-policy is asked for
let shareGate = null;         // a promise the next POST /shares waits on
let shareAsked = null;        // resolved when POST /shares is asked for
const posted = [];
async function apiRequest(path, opts) {
    if (path === '/groups') {
        everyAsked += 1;
        if (every instanceof Error) throw every;
        return every;
    }
    if (path === '/share-policy') {
        policyReads += 1;
        if (policyAsked) { const a = policyAsked; policyAsked = null; a(); }
        if (policyGate) { const g = policyGate; policyGate = null; await g; }
        const a = policyAnswer;
        if (a instanceof Error) throw a;
        return JSON.parse(JSON.stringify(a));
    }
    if (path === '/shares') {
        posted.push(JSON.parse(opts.body));
        if (shareAsked) { const a = shareAsked; shareAsked = null; a(); }
        if (shareGate) { const g = shareGate; shareGate = null; await g; }
        const a = shareAnswers.shift();
        if (a && a.status) { const e = new Error(a.detail || 'refused'); e.status = a.status; throw e; }
        return a || { link_token: 'tok' };
    }
    throw new Error('unexpected ' + path);
}
// What the dialog waits for (knownFor in app.js, held by test_ui_not_known_is_not_none.py): the answer to the newest
// question.
let knownAsked = 0;
async function knownFor(place, button, path) {
    const mine = ++knownAsked;
    button.disabled = place.disabled = true;
    place.replaceChildren(_el('option', null, 'Loading…'));
    const known = await apiRequest(path);
    if (mine !== knownAsked) return null;
    place.disabled = false;
    return known;
}
"""

SCENARIOS = r"""
function tag(id, over) {
    return Object.assign({ id, name: id, allowed_audiences: ['anyone_internal', 'users', 'departments'],
        allow_view_only: true, default_view_only: false, force_view_only: false, view_only_preview: true,
        allow_custom: true, max_lifetime_minutes: 129600 }, over || {});
}
function snap() {
    return { tag: els['share-tag-select'].value, audience: els['share-audience-select'].value,
             users: _shareCreate.userIds.slice(), depts: _shareCreate.deptIds.slice(),
             chips: (els['share-user-chips'] ? els['share-user-chips'].children : []).map(c => c.textContent),
             usersShown: els['share-users-group'].style.display !== 'none',
             deptsShown: els['share-depts-group'].style.display !== 'none', deptPicker: deptPickerDrawn,
             error: els['share-create-error'].textContent, submitDisabled: els['share-create-submit'].disabled,
             voChecked: els['share-view-only'].checked, voShown: els['share-viewonly-group'].style.display !== 'none' };
}
function post(p) {
    return p ? { aud: p.claim_audience, users: p.audience_user_ids || null, depts: p.audience_department_ids || null,
                 vo: p.view_only_shown, voSent: p.view_only === undefined ? null : p.view_only } : null;
}
async function open(tags) {
    policyAnswer = { sharing_enabled: true, tags };
    await openCreateShareModal('file', 'f1', 'F');
}
function pick(tagId, aud) {
    els['share-tag-select'].value = tagId; onShareTagChange();
    els['share-audience-select'].value = aud; onShareAudienceChange();
}
async function refused(tags, reloadTags, setup, enabled) {
    posted.length = 0; deptPickerDrawn = null;
    await open(tags);
    setup();
    shareAnswers = [{ status: 409, detail: 'this tag does not allow view-only shares' }, null];
    policyAnswer = { sharing_enabled: enabled !== false, tags: reloadTags };
    await submitCreateShare();
    const after = snap();
    await submitCreateShare();          // "press Create share again"
    return { after, first: post(posted[0]), second: post(posted[1]) };
}
const noVo = { allow_view_only: false };
// Tags are listed by name, so the tag picked is usually not the first: this one sorts before it.
const first = tag('Alpha', { allowed_audiences: ['departments'], force_view_only: true, default_view_only: true });
function people() {
    pick('Normal', 'users');
    _shareCreate.userIds.push('u1'); _shareCreate.usersById.u1 = { id: 'u1', username: 'alice' };
    els['share-view-only'].checked = true;
}
(async () => {
    const out = {};
    // The maker picked "Specific users" with one person on a tag whose audiences start with anyone_internal, and
    // ticked view-only; the tag then stops allowing view-only.
    out.users = await refused([first, tag('Normal')], [first, tag('Normal', noVo)], people);
    // The same with departments.
    out.depts = await refused([first, tag('Normal')], [first, tag('Normal', noVo)], () => {
        pick('Normal', 'departments');
        _shareCreate.deptIds.push('d1');
        els['share-view-only'].checked = true;
    });
    // The tag allows view-only again by the time the tags are read: the maker's tick stays as they left it.
    out.allowed_again = await refused([first, tag('Normal')], [first, tag('Normal')], people);
    // The tag no longer offers sharing with named people either.
    out.audience_gone = await refused([first, tag('Normal')],
        [first, tag('Normal', { allow_view_only: false, allowed_audiences: ['anyone_internal'] })], people);
    // Only the audience went; view-only is still allowed.
    out.audience_only_gone = await refused([first, tag('Normal')],
        [first, tag('Normal', { allowed_audiences: ['anyone_internal'] })], people);
    // The tag picked is no longer offered.
    out.tag_gone = await refused([tag('Alpha'), tag('Picked', { force_view_only: true, default_view_only: true })],
        [tag('Alpha')], () => { pick('Picked', 'anyone_internal'); });
    // Sharing was turned off: the dialog's own sentence stays, and the button stays off.
    out.sharing_off = await refused([tag('Forced', { force_view_only: true, default_view_only: true })], [],
        () => { pick('Forced', 'users'); _shareCreate.userIds.push('u1'); }, false);
    // No tag is left for this person: the same.
    out.no_tags = await refused([tag('Forced', { force_view_only: true, default_view_only: true })], [],
        () => { pick('Forced', 'users'); _shareCreate.userIds.push('u1'); });
    // The tags cannot be read: everything stays as it was.
    posted.length = 0;
    await open([tag('Forced', { force_view_only: true, default_view_only: true })]);
    pick('Forced', 'users'); _shareCreate.userIds.push('u1'); _shareCreate.usersById.u1 = { id: 'u1', username: 'alice' };
    shareAnswers = [{ status: 409 }];
    policyAnswer = new Error('down');
    await submitCreateShare();
    out.unreadable = snap();
    // While the tags are being read: the button is off and nothing is said yet; a person removed and the audience
    // kept in the meantime stay as the maker left them.
    posted.length = 0;
    await open([first, tag('Normal')]);
    people(); _shareCreate.userIds.push('u2'); _shareCreate.usersById.u2 = { id: 'u2', username: 'bob' };
    shareAnswers = [{ status: 409 }, null];
    policyAnswer = { sharing_enabled: true, tags: [first, tag('Normal', noVo)] };
    let release; policyGate = new Promise(r => { release = r; });
    const asked = new Promise(r => { policyAsked = r; });
    const pending = submitCreateShare();
    await asked;
    out.held = snap();
    _shareCreate.userIds = _shareCreate.userIds.filter(id => id !== 'u2');   // the maker removes bob
    release();
    await pending;
    out.after_held = snap();
    // The same, where the maker changes who to share with while the tags are read: the change is kept and sent.
    async function heldRefusal(setup, change) {
        posted.length = 0; deptPickerDrawn = null;
        await open([first, tag('Normal')]);
        setup();
        shareAnswers = [{ status: 409 }, null];
        policyAnswer = { sharing_enabled: true, tags: [first, tag('Normal', noVo)] };
        let release; policyGate = new Promise(r => { release = r; });
        const asked = new Promise(r => { policyAsked = r; });
        const pending = submitCreateShare();
        await asked;
        change();
        release();
        await pending;
        const after = snap();
        await submitCreateShare();
        return { after, first: post(posted[0]), second: post(posted[1]) };
    }
    // From anyone internal to one named person.
    out.held_audience = await heldRefusal(() => {
        pick('Normal', 'anyone_internal'); els['share-view-only'].checked = true;
    }, () => {
        els['share-audience-select'].value = 'users'; onShareAudienceChange();
        _shareCreate.userIds.push('u9'); _shareCreate.usersById.u9 = { id: 'u9', username: 'zed' };
    });
    // One of two departments removed.
    out.held_depts = await heldRefusal(() => {
        pick('Normal', 'departments'); _shareCreate.deptIds.push('d1', 'd2'); els['share-view-only'].checked = true;
    }, () => {
        _shareCreate.deptIds = _shareCreate.deptIds.filter(id => id !== 'd2');
    });
    // Any other refusal reads nothing again and shows the server's sentence.
    posted.length = 0;
    await open([tag('Normal')]);
    pick('Normal', 'users'); _shareCreate.userIds.push('u1');
    const readsBefore = policyReads;
    shareAnswers = [{ status: 400, detail: 'max_downloads exceeds the cap' }];
    await submitCreateShare();
    out.other = { reads: policyReads - readsBefore, after: snap() };
    // The dialog closed and opened again while something the earlier open started is still on its way: whatever it
    // finds out later is dropped, and the newer dialog shows only its own.
    function shown() {
        return Object.assign(snap(), { tags: els['share-tag-select'].children.map(o => o.value),
            policyTags: ((_shareCreate.policy && _shareCreate.policy.tags) || []).map(t => t.id),
            target: _shareCreate.targetType, link: els['share-link-value'].textContent,
            fieldsShown: els['share-create-fields'].style.display !== 'none',
            resultShown: els['share-create-result'].style.display !== 'none',
            submitShown: els['share-create-submit'].style.display !== 'none',
            tagSelectDisabled: els['share-tag-select'].disabled });
    }
    // An open whose tags come back after a newer open's.
    policyAnswer = { sharing_enabled: true, tags: [tag('Old')] };
    let releaseFirst; policyGate = new Promise(r => { releaseFirst = r; });
    const askedFirst = new Promise(r => { policyAsked = r; });
    const firstOpen = openCreateShareModal('file', 'f1', 'F');
    await askedFirst;
    await open([tag('New')]);
    const reopened = shown();
    policyAnswer = { sharing_enabled: true, tags: [tag('Old')] };
    releaseFirst();
    await firstOpen;
    out.open_superseded = { before: reopened, after: shown() };
    // A share being made when the dialog is opened again: the new dialog is not turned into its result.
    await open([tag('Normal')]);
    pick('Normal', 'anyone_internal');
    shareAnswers = [{ link_token: 'earlier-one' }];
    toasts.length = 0;
    let releaseCreate; shareGate = new Promise(r => { releaseCreate = r; });
    const askedCreate = new Promise(r => { shareAsked = r; });
    const pendingCreate = submitCreateShare();
    await askedCreate;
    await open([tag('Other')]);
    const beforeCreate = shown();
    releaseCreate();
    await pendingCreate;
    out.create_superseded = { before: beforeCreate, after: shown(), toasts: toasts.slice() };
    // A refusal whose tags are being read again when the dialog is opened again: neither its tags nor its sentence
    // reach the new dialog.
    await open([first, tag('Normal')]);
    people();
    shareAnswers = [{ status: 409 }];
    let releaseReload; policyGate = new Promise(r => { releaseReload = r; });
    const askedReload = new Promise(r => { policyAsked = r; });
    const pendingRefusal = submitCreateShare();
    await askedReload;
    await open([tag('Fresh')]);
    const beforeRefusal = shown();
    policyAnswer = { sharing_enabled: true, tags: [first, tag('Normal', noVo)] };
    releaseReload();
    await pendingRefusal;
    out.refusal_superseded = { before: beforeRefusal, after: shown() };
    // The next three are each checked while the newer dialog's own tags are still being read, and after they land.
    // gated(): a promise to release the next /share-policy read, and one resolved when it is asked for.
    function gated() {
        let release; policyGate = new Promise(r => { release = r; });
        const asked = new Promise(r => { policyAsked = r; });
        return { release, asked };
    }
    // A share refused for another reason (400) after the dialog was opened again.
    await open([tag('Normal')]);
    pick('Normal', 'anyone_internal');
    shareAnswers = [{ status: 400, detail: 'max_downloads exceeds the cap' }];
    let releaseBad; shareGate = new Promise(r => { releaseBad = r; });
    const askedBad = new Promise(r => { shareAsked = r; });
    const pendingBad = submitCreateShare();
    await askedBad;
    policyAnswer = { sharing_enabled: true, tags: [tag('Newer')] };
    const newer1 = gated();
    const newerOpen1 = openCreateShareModal('file', 'file-two', 'two.txt');
    await newer1.asked;
    const pending1 = shown();
    releaseBad(); await pendingBad;
    const afterBad = shown();
    newer1.release(); await newerOpen1;
    out.refused_superseded = { pending: pending1, after: afterBad, landed: shown() };
    // A refusal whose second read of the tags fails, after the dialog was opened again.
    await open([first, tag('Normal')]);
    people();
    shareAnswers = [{ status: 409 }];
    const reread = gated();
    const pendingReread = submitCreateShare();
    await reread.asked;
    const newer2 = gated();
    const newerOpen2 = openCreateShareModal('file', 'file-three', 'three.txt');
    await newer2.asked;
    const pending2 = shown();
    policyAnswer = new Error('down');
    reread.release(); await pendingReread;
    const afterReread = shown();
    policyAnswer = { sharing_enabled: true, tags: [tag('Newest')] };
    newer2.release(); await newerOpen2;
    out.failed_reread_superseded = { pending: pending2, after: afterReread, landed: shown() };
    // An open that has its tags and waits on the department list when the dialog is opened again.
    policyAnswer = { sharing_enabled: true, tags: [tag('Old')] };
    let releaseGroups; groupsGate = new Promise(r => { releaseGroups = r; });
    const askedGroups = new Promise(r => { groupsAsked = r; });
    const waiting = openCreateShareModal('file', 'file-four', 'four.txt');
    await askedGroups;
    policyAnswer = { sharing_enabled: true, tags: [tag('New')] };
    const newer3 = gated();
    const newerOpen3 = openCreateShareModal('folder', 'folder-four', 'reports');
    await newer3.asked;
    const pending3 = shown();
    releaseGroups(); await waiting;
    const afterGroups = shown();
    newer3.release(); await newerOpen3;
    out.groups_superseded = { pending: pending3, after: afterGroups, landed: shown() };
    // Which departments are offered, and what is said where there are none or where they could not be read.
    async function departmentsOf(role, answers) {
        currentUser = { id: 'me', role };
        everyAsked = 0; offered = notLoaded = null; toasts.length = 0;
        const got = [];
        const look = () => {
            got.push({ offered, notLoaded: notLoaded && notLoaded.text });
            offered = null;
        };
        [own, every] = answers.shift();
        await open([tag('Normal')]);
        pick('Normal', 'departments');
        look();
        while (answers.length) {
            [own, every] = answers.shift();
            const { again } = notLoaded;
            notLoaded = null;
            await again();
            look();
        }
        return { got, everyAsked, toasts: toasts.slice() };
    }
    const [north, south] = [{ id: 'd1', name: 'North' }, { id: 'd2', name: 'South' }];
    const refusedList = Object.assign(new Error('Admin privileges required'), { status: 403 });
    out.departments = {
        person: await departmentsOf('user', [[[north], refusedList]]),
        inNone: await departmentsOf('user', [[[], refusedList]]),
        unread: await departmentsOf('user', [[null, refusedList], [[north], refusedList]]),
        administrator: await departmentsOf('admin', [[[north], [north, south]]]),
        busy: await departmentsOf('admin', [[[north], new Error('busy')], [[north], [north, south]]]),
    };
    process.stdout.write(JSON.stringify(out));
})().catch(e => { console.error(e); process.exit(1); });
"""


def _run(section: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PAGE + section + SCENARIOS, capture_output=True, text=True,
                          encoding="utf-8", timeout=120, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


@pytest.fixture(scope="module")
def out():
    return _run(_section())


def test_whoever_shares_is_offered_their_own_departments_and_an_administrator_every_one(out):
    """Only administrators may read the list of all, so nobody else's page asks for it, and no warning comes. What
    could not be read is said in its place, and asked again there. Mutations: everybody asks for the list of all; a
    failed answer is taken for no departments: each caught."""
    own, none = "You are in no department.", "none exist"
    failed = {"offered": None, "notLoaded": "The departments could not be loaded."}

    def offers(names, where_none):
        return {"offered": {"names": names, "none": where_none}, "notLoaded": None}
    assert out["departments"] == {
        "person": {"got": [offers(["North"], own)], "everyAsked": 0, "toasts": []},
        "inNone": {"got": [offers([], own)], "everyAsked": 0, "toasts": []},
        "unread": {"got": [failed, offers(["North"], own)], "everyAsked": 0, "toasts": []},
        "administrator": {"got": [offers(["North", "South"], none)], "everyAsked": 1, "toasts": []},
        "busy": {"got": [failed, offers(["North", "South"], none)], "everyAsked": 2, "toasts": []},
    }


def test_people_picked_stay_picked_and_the_maker_is_told_the_share_can_be_downloaded(out):
    users = out["users"]
    assert users["first"] == {"aud": "users", "users": ["u1"], "depts": None, "vo": True, "voSent": True}, users
    after = users["after"]
    assert after["tag"] == "Normal" and after["audience"] == "users" and after["users"] == ["u1"], after
    assert after["chips"] == ["alice"] and after["usersShown"] is True, after
    assert after["error"] == VIEW_ONLY_GONE and after["submitDisabled"] is False, after
    assert after["voChecked"] is False and after["voShown"] is False, after
    assert users["second"] == {"aud": "users", "users": ["u1"], "depts": None, "vo": False, "voSent": None}, users


def test_departments_picked_stay_picked_and_the_picker_is_drawn_with_them(out):
    depts = out["depts"]
    after = depts["after"]
    assert after["audience"] == "departments" and after["depts"] == ["d1"] and after["deptsShown"] is True, after
    assert after["deptPicker"] == ["d1"], after
    assert after["error"] == VIEW_ONLY_GONE and after["submitDisabled"] is False, after
    assert depts["second"] == {"aud": "departments", "users": None, "depts": ["d1"], "vo": False, "voSent": None}


def test_the_makers_view_only_tick_stays_where_the_tag_still_lets_them_choose(out):
    again = out["allowed_again"]
    after = again["after"]
    assert after["voChecked"] is True and after["voShown"] is True and after["users"] == ["u1"], after
    assert after["error"] == CHANGED, after
    assert again["second"] == {"aud": "users", "users": ["u1"], "depts": None, "vo": True, "voSent": True}, again


def test_who_to_share_with_no_longer_offered_is_said_and_not_carried_over(out):
    after = out["audience_gone"]["after"]
    assert after["tag"] == "Normal" and after["audience"] == "anyone_internal" and after["users"] == [], after
    assert after["error"] == BOTH_GONE and after["submitDisabled"] is False, after
    only = out["audience_only_gone"]["after"]
    assert only["audience"] == "anyone_internal" and only["error"] == AUDIENCE_GONE, only


def test_a_tag_no_longer_offered_is_said(out):
    after = out["tag_gone"]["after"]
    assert after["tag"] == "Alpha" and after["error"] == TAG_GONE and after["submitDisabled"] is False, after


def test_sharing_off_or_no_tag_left_keeps_the_dialogs_own_sentence_and_the_button_off(out):
    off = out["sharing_off"]["after"]
    assert off["error"] == "Sharing is not enabled on this deployment." and off["submitDisabled"] is True, off
    none = out["no_tags"]["after"]
    assert none["error"] == "You do not have permission to create shares here." and none["submitDisabled"] is True


def test_tags_that_cannot_be_read_leave_everything_as_it_was(out):
    after = out["unreadable"]
    assert after["tag"] == "Forced" and after["audience"] == "users" and after["users"] == ["u1"], after
    assert after["error"] == CHANGED and after["submitDisabled"] is False, after


def test_while_the_tags_are_read_the_button_is_off_and_a_change_made_then_is_kept(out):
    held = out["held"]
    assert held["submitDisabled"] is True and held["error"] == "", held
    after = out["after_held"]
    assert after["users"] == ["u1"] and after["chips"] == ["alice"] and after["audience"] == "users", after
    assert after["error"] == VIEW_ONLY_GONE and after["submitDisabled"] is False, after


def test_who_to_share_with_changed_while_the_tags_are_read_is_what_the_next_press_sends(out):
    audience = out["held_audience"]
    assert audience["first"]["aud"] == "anyone_internal", audience
    assert audience["after"]["audience"] == "users" and audience["after"]["chips"] == ["zed"], audience
    assert audience["second"] == {"aud": "users", "users": ["u9"], "depts": None, "vo": False, "voSent": None}
    depts = out["held_depts"]
    assert depts["first"]["depts"] == ["d1", "d2"], depts
    assert depts["after"]["depts"] == ["d1"] and depts["after"]["deptPicker"] == ["d1"], depts
    assert depts["second"] == {"aud": "departments", "users": None, "depts": ["d1"], "vo": False, "voSent": None}


def test_any_other_refusal_reads_nothing_again(out):
    other = out["other"]
    assert other["reads"] == 0, other
    assert other["after"]["error"] == "max_downloads exceeds the cap" and other["after"]["users"] == ["u1"], other


def test_an_open_superseded_by_a_newer_one_leaves_the_newer_dialog_as_it_is(out):
    seen = out["open_superseded"]
    assert seen["before"]["tags"] == ["New"] and seen["before"]["policyTags"] == ["New"], seen
    assert seen["after"] == seen["before"], seen


def test_a_share_made_while_the_dialog_was_opened_again_does_not_become_the_new_dialogs_result(out):
    seen = out["create_superseded"]
    before, after = seen["before"], seen["after"]
    assert before["fieldsShown"] and not before["resultShown"] and before["link"] != "earlier-one", before
    assert after == before, seen
    # The share was made: the person is told, outside the dialog.
    assert seen["toasts"] == [["Share created", "success"]], seen


def test_a_refusal_read_again_while_the_dialog_was_opened_again_does_not_reach_the_new_dialog(out):
    seen = out["refusal_superseded"]
    before, after = seen["before"], seen["after"]
    assert before["tags"] == ["Fresh"] and before["error"] == "" and before["submitDisabled"] is False, before
    assert after == before, seen


def _pending_then_landed(seen, tags):
    """The newer dialog untouched by the earlier one: the same while its own tags are read and after the earlier
    answer came, still loading with Create off and nothing said; then showing its own tags, with Create on."""
    pending, after, landed = seen["pending"], seen["after"], seen["landed"]
    assert after == pending, seen
    assert pending["tags"] == ["Loading…"] and pending["tagSelectDisabled"] is True, pending
    assert pending["submitDisabled"] is True and pending["error"] == "", pending
    assert landed["tags"] == tags and landed["policyTags"] == tags, landed
    assert landed["error"] == "" and landed["submitDisabled"] is False and not landed["resultShown"], landed


def test_a_refusal_for_another_reason_does_not_reach_a_dialog_opened_again(out):
    _pending_then_landed(out["refused_superseded"], ["Newer"])


def test_a_refusal_whose_second_read_fails_does_not_reach_a_dialog_opened_again(out):
    _pending_then_landed(out["failed_reread_superseded"], ["Newest"])


def test_an_open_waiting_on_the_department_list_does_not_reach_a_dialog_opened_again(out):
    seen = out["groups_superseded"]
    _pending_then_landed(seen, ["New"])
    for name in ("pending", "after", "landed"):
        assert "Old" not in seen[name]["tags"] and "Old" not in seen[name]["policyTags"], (name, seen[name])
