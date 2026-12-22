"""The Activity page's own arithmetic, run under Node: where a live row goes, which page numbers show,
what a link or a saved search holds, and where a time range starts.

Each of these decides something a person sees without the server being asked again: a late row put
out of order, a total that counts a row twice, a page number the server cannot open, a copied link
that restores different filters, a saved search that loads as something else. So the tests run the
SHIPPED functions, lifted out of ``static/js/activity.js`` verbatim, against a small stand-in for the
page's state. What the browser draws is the UI lane (``test_ui_activity*.py``).
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "static" / "js" / "activity.js").read_text(encoding="utf-8")
_APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
# The headers a request of the session sends: the page's own (app.js), which activity.js calls.
_AUTH_START = _APP.index("\nfunction authHeaders(") + 1
AUTH_HEADERS = _APP[_AUTH_START:_APP.index("\n}\n", _AUTH_START) + 3]


def _fn(name: str) -> str:
    """One function of the page, verbatim: a one-line body, or up to its closing brace."""
    head = f"\n    async function {name}(" if f"\n    async function {name}(" in JS else f"\n    function {name}("
    start = JS.index(head) + 1
    line = JS[start:JS.index("\n", start)]
    if line.rstrip().endswith("}") and line.count("{") == line.count("}"):
        return line + "\n"
    return JS[start:JS.index("\n    }\n", start) + 7]


def _line(head: str) -> str:
    start = JS.index("\n    " + head) + 1
    return JS[start:JS.index("\n", start) + 1]


VOCABULARY = JS[JS.index("    const CHANNELS"):JS.index("    // ---- state")]


def _node(body: str, tz: str = "UTC") -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    env = dict(os.environ, TZ=tz)
    done = subprocess.run([node, "-"], input=body, capture_output=True, text=True, encoding="utf-8",
                          timeout=60, cwd=str(ROOT), env=env)
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.strip(), "the harness wrote nothing"
    return json.loads(done.stdout)


# ---- where a live row goes -----------------------------------------------------------------------

ARRIVE = "".join(_fn(n) for n in ("rowKey", "noteNewest", "arrive", "insertRows")) + _line("const newerFirst =")
ARRIVE_STUBS = """
let HOLD = null;
const calls = { highlighted: null, burst: null, pill: 0 };
const holdReason = () => HOLD;
const renderPill = () => { calls.pill++; };
const renderCount = () => {}, renderPager = () => {}, watchHeld = () => {}, renderDetail = () => {};
const announceNew = () => {};
const burstReload = (n) => { calls.burst = n; };
const renderList = (light) => { calls.highlighted = light ? Array.from(light) : null; };
const row = (id, t) => ({ id, timestamp: t, cursor: 'c-' + id });
// Page 1 of 25 rows, one a second from 10:00:25 down to 10:00:01; 60 rows match in all.
const page = () => Array.from({ length: 25 }, (_, i) => row('r' + (25 - i), `2026-09-28T10:00:${String(25 - i).padStart(2, '0')}+00:00`));
let S = { rows: page(), total: 60, pages: 3, pageSize: '25', page: 1, allDone: true, held: [], heldExtra: 0,
          heldIds: new Set(), heldBurst: false, detailOpen: false, selectedId: null, detail: null,
          newestRow: null, newestCursor: null, highlightOff: false };
noteNewest(S.rows);
const ids = () => S.rows.map((r) => r.id);
"""


def test_a_new_row_goes_on_top_a_late_one_in_its_place_and_an_older_one_only_counts():
    """The page keeps its size, the total counts all three, and only the two that belong on it go in."""
    out = _node(ARRIVE + ARRIVE_STUBS + """
arrive([row('new', '2026-09-28T10:01:00+00:00'),
        row('late', '2026-09-28T10:00:12.5+00:00'),       // committed late: older than rows on screen
        row('old', '2026-09-28T09:00:00+00:00')]);        // belongs to a later page
console.log(JSON.stringify({ ids: ids(), total: S.total, pages: S.pages, lit: calls.highlighted,
                              newest: S.newestCursor }));
""")
    assert out["ids"][0] == "new"
    assert out["ids"][:14] == ["new"] + [f"r{n}" for n in range(25, 12, -1)]
    assert out["ids"][14] == "late" and out["ids"][15] == "r12"
    assert len(out["ids"]) == 25 and "old" not in out["ids"]          # the page keeps its size
    assert out["ids"][-1] == "r3"                                     # r2 and r1 moved to page 2
    assert out["total"] == 63
    assert sorted(out["lit"]) == ["late", "new"]
    assert out["newest"] == "c-new"


@pytest.mark.parametrize("why", ["detail", "scroll", "pointer", "keys"])
def test_while_someone_is_reading_new_rows_wait_behind_the_pill(why):
    out = _node(ARRIVE + ARRIVE_STUBS + f"""
HOLD = '{why}';
const before = ids();
arrive([row('new', '2026-09-28T10:01:00+00:00')]);
console.log(JSON.stringify({{ same: JSON.stringify(before) === JSON.stringify(ids()), held: S.held.map((r) => r.id),
                              total: S.total, pill: calls.pill }}));
""")
    assert out == {"same": True, "held": ["new"], "total": 61, "pill": 1}


def test_on_a_later_page_new_rows_are_only_counted():
    out = _node(ARRIVE + ARRIVE_STUBS + """
S.page = 2;
const before = ids();
arrive([row('new', '2026-09-28T10:01:00+00:00')]);
console.log(JSON.stringify({ same: JSON.stringify(before) === JSON.stringify(ids()),
                              heldIds: Array.from(S.heldIds), extra: S.heldExtra, total: S.total }));
""")
    assert out == {"same": True, "heldIds": ["new"], "extra": 1, "total": 61}


def test_the_safety_poll_overlap_does_not_count_a_row_twice():
    """The poll reads two minutes back from the newest row held. A row it returns that is older than
    that and below the rows on screen was counted when it came (it is on a later page); one that falls
    among the rows on screen was committed late and is new."""
    out = _node(ARRIVE + ARRIVE_STUBS + """
arrive([row('r25', '2026-09-28T10:00:25+00:00'),              // already on screen
        row('late', '2026-09-28T10:00:20.5+00:00'),          // among the rows on screen: new
        row('below', '2026-09-28T09:59:00+00:00')], { fromPoll: true });
console.log(JSON.stringify({ total: S.total, lit: calls.highlighted, has: ids().includes('below') }));
""")
    assert out == {"total": 61, "lit": ["late"], "has": False}


def test_more_new_rows_than_the_page_holds_read_page_one_again():
    out = _node(ARRIVE + ARRIVE_STUBS + """
const many = Array.from({ length: 30 }, (_, i) => row('n' + i, `2026-09-28T10:0${1 + Math.floor(i / 10)}:${String(i % 10).padStart(2, '0')}+00:00`));
arrive(many);
console.log(JSON.stringify({ burst: calls.burst, lit: calls.highlighted, first: ids()[0] }));
""")
    assert out == {"burst": 30, "lit": None, "first": "r25"}


def test_rows_are_ordered_by_time_then_id_whatever_the_fraction():
    out = _node(_fn("rowKey") + _line("const newerFirst =") + """
const rows = [
  { id: 'b', timestamp: '2026-09-28T10:00:00+00:00' },
  { id: 'a', timestamp: '2026-09-28T10:00:00+00:00' },
  { id: 'c', timestamp: '2026-09-28T10:00:00.5+00:00' },
  { id: 'd', timestamp: '2026-09-28T10:00:00.123456+00:00' },
  { id: 'e', timestamp: '2026-09-28T10:00:01+00:00' },
  { id: 'f', timestamp: '2026-09-28T10:00:00.050000+00:00' },
];
console.log(JSON.stringify(rows.slice().sort(newerFirst).map((r) => r.id)));
""")
    assert out == ["e", "c", "d", "f", "b", "a"]


# ---- page numbers ---------------------------------------------------------------------------------

PAGES = _line("const MAX_OFFSET") + _fn("pageNumbers")


@pytest.mark.parametrize("size,total,current,last,want", [
    ("25", 1284, 1, 52, [1, 2, 3, None, 52]),
    ("25", 1284, 26, 52, [1, None, 24, 25, 26, 27, 28, None, 52]),
    ("25", 1284, 52, 52, [1, None, 50, 51, 52]),
    ("50", 120, 2, 3, [1, 2, 3]),
    # A million rows at 100 a page: the pages beside the current one are more than 100,000 rows from
    # both ends, which the server does not open by number, so only "…" stands for them.
    ("100", 1_000_000, 5000, 10000, [1, None, 5000, None, 10000]),
])
def test_page_numbers_show_the_ends_the_neighbours_and_only_pages_the_server_opens(size, total, current, last, want):
    out = _node(PAGES + f"""
const S = {{ pageSize: '{size}', total: {total} }};
console.log(JSON.stringify(pageNumbers({current}, {last})));
""")
    assert out == want


# ---- addresses ------------------------------------------------------------------------------------

def test_the_network_of_an_address():
    out = _node(_fn("cidrOf") + _fn("expandV6") + """
console.log(JSON.stringify(['203.0.113.7', '2001:db8::1', '2001:0db8:0000:0042:0000:8a2e:0370:7334', '::1',
  'fe80::1%eth0', '::ffff:192.0.2.1', 'nonsense', ''].map(cidrOf)));
""")
    assert out == ["203.0.113.0/24", "2001:db8:0:0::/64", "2001:db8:0:42::/64", "0:0:0:0::/64",
                   "fe80:0:0:0::/64", None, None, None]


@pytest.mark.parametrize("value,ok", [
    ("203.0.113.7", True), ("203.0.113.0/24", True), ("0.0.0.0/0", True), ("256.1.1.1", False),
    ("203.0.113.7/33", False), ("2001:db8::1", True), ("2001:db8::/32", True), ("::1", True),
    ("::ffff:192.0.2.1", True), ("1:2:3:4:5:6:7:8", True), ("1:2:3", False), ("2001:db8::1/129", False),
    ("1::2::3", False), ("2001:db8:::1", False), (":1::2", False), ("1::2:", False),
    ("1::2:3:4:5:6:7:8", False), ("::", True), ("1:2:3:4:5:6:192.0.2.1", True), ("::ffff:192.0.2.256", False),
    ("alex", False), ("203.0.113", False), ("", False),
])
def test_an_address_is_checked_before_anything_is_sent(value, ok):
    out = _node(_fn("validAddress") + f"console.log(JSON.stringify(validAddress({json.dumps(value)})));")
    assert out is ok


# ---- the URL hash ---------------------------------------------------------------------------------

HASH = VOCABULARY + _fn("emptyFilters") + _fn("toDate") + _line("const list = ") + _fn("hashParams") + \
    _fn("selectedTime") + _fn("readHash")


def test_a_link_restores_the_state_it_was_copied_from():
    out = _node(HASH + """
const f = Object.assign(emptyFilters(), {
  cat: ['sign_in', 'files'], act: ['vault_created'], status: ['failed', 'authorized'], ch: ['sftp', 'web'],
  user: 'alex & co', userMatch: 'exact', ip: '203.0.113.0/24', tcId: '7c1e', tcName: 'Acme audit',
  vault: 'f00d', q: 'invoice #3', time: { from: '2026-09-25T12:00:00.000Z', to: '2026-09-25T18:00:00.000Z' } });
const S = { range: { kind: 'custom', from: '2026-09-20T00:00:00.000Z', to: '2026-09-27T00:00:00.000Z' }, f,
            pageSize: '25', page: 3, selectedId: 'ev-1' };
const back = readHash('#activity?' + hashParams(true).toString());
console.log(JSON.stringify({ back, same: JSON.stringify(back.f) === JSON.stringify(f) }));
""")
    back = out["back"]
    assert out["same"], back["f"]
    assert back["range"] == {"kind": "custom", "from": "2026-09-20T00:00:00.000Z", "to": "2026-09-27T00:00:00.000Z"}
    assert back["page"] == 3 and back["ev"] == "ev-1"


def test_a_hand_made_link_is_read_as_what_the_page_offers_and_no_more():
    out = _node(HASH + """
const long = 'x'.repeat(500);
console.log(JSON.stringify([
  readHash('#activity?range=forever&status=failed,deleted&ch=carrier,sftp&user=' + long + '&page=-4&t=soon~later'),
  readHash('#activity?range=custom&to=2026-09-27T00:00:00Z'),
  readHash('#activity?noAccount=1&user=alex'),
  readHash('#vaults'),
]));
""")
    odd, no_start, no_account, other = out
    assert odd["range"]["kind"] == "7d"
    assert odd["f"]["status"] == ["failed"] and odd["f"]["ch"] == ["sftp"]
    assert len(odd["f"]["user"]) == 128 and odd["page"] == 1 and odd["f"]["time"] is None
    assert no_start["range"] == {"kind": "all", "from": None, "to": "2026-09-27T00:00:00Z"}
    assert no_account["f"]["noAccount"] is True and no_account["f"]["user"] == ""
    assert other is None


def test_a_link_to_an_event_carries_its_time():
    """An event of a day the archive keeps is read by its id and its time (the server looks for it in that hour), so
    a link to it, copied or in the address bar, carries the time the page has for it: from its details, its row, or
    the link it was opened from. A hand-made time that is not one is dropped."""
    out = _node(HASH + _fn("linkToEvent") + """
const location = { origin: 'https://vault.example', pathname: '/' };
const TS = '2026-07-30T03:17:00.123456+00:00';
const base = { range: { kind: 'custom', from: '2026-07-01T00:00:00.000Z', to: null }, f: emptyFilters(), pageSize: '50',
               page: 1, rows: [], detail: null, linkedAt: null };
const read = (S_) => { S = S_; return readHash('#activity?' + hashParams(true).toString()); };
let S;
const fromDetail = read(Object.assign({}, base, { selectedId: 'ev-1', detail: { id: 'ev-1', timestamp: TS } }));
const fromRow = read(Object.assign({}, base, { selectedId: 'ev-2', rows: [{ id: 'ev-2', timestamp: TS }] }));
const fromLink = read(Object.assign({}, base, { selectedId: 'ev-3', linkedAt: { id: 'ev-3', at: TS } }));
const unknown = read(Object.assign({}, base, { selectedId: 'ev-4', detail: { id: 'ev-1', timestamp: TS },
                                               linkedAt: { id: 'ev-1', at: TS } }));
S = base;
const copied = linkToEvent('ev-5', TS);
const back = readHash(copied.slice(copied.indexOf('#')));
const odd = [readHash('#activity?ev=ev-6&at=soon'), readHash('#activity?ev=ev-6&at=' + '1'.repeat(65)),
             readHash('#activity?ev=ev-6')];
console.log(JSON.stringify({ fromDetail, fromRow, fromLink, unknown, copied, back, odd }));
""")
    ts = "2026-07-30T03:17:00.123456+00:00"
    for name, ev in (("fromDetail", "ev-1"), ("fromRow", "ev-2"), ("fromLink", "ev-3")):
        assert (out[name]["ev"], out[name]["at"]) == (ev, ts), name
    assert (out["unknown"]["ev"], out["unknown"]["at"]) == ("ev-4", None)
    assert out["copied"].startswith("https://vault.example/#activity?range=custom&")
    assert (out["back"]["ev"], out["back"]["at"]) == ("ev-5", ts)
    assert [(o["ev"], o["at"]) for o in out["odd"]] == [("ev-6", None)] * 3


# ---- the filters as the API reads them ----------------------------------------------------------

CATALOG = """
const S = { catalog: { categories: [
  { key: 'sign_in', actions: [{ name: 'login_success' }, { name: 'login_failure' }] },
  { key: 'files', actions: [{ name: 'file_upload' }, { name: 'file_download' }] } ] },
  actionInfo: { login_success: { category: 'sign_in' }, login_failure: { category: 'sign_in' },
                file_upload: { category: 'files' }, file_download: { category: 'files' } } };
"""


def test_a_whole_category_and_single_events_from_another_are_either_or():
    """The API narrows by categories AND events; the page means "this category, or these events", so it
    widens each list by the other's members."""
    out = _node(CATALOG + _fn("actionCategory") + _fn("actionsOf") + _fn("catActInto") + """
const both = new URLSearchParams(); catActInto(both, { cat: ['files'], act: ['login_failure'] });
const one = new URLSearchParams(); catActInto(one, { cat: ['files'], act: [] });
console.log(JSON.stringify({ cat: both.getAll('category'), act: both.getAll('action'),
                              oneCat: one.getAll('category'), oneAct: one.getAll('action') }));
""")
    assert out == {"cat": ["files", "sign_in"], "act": ["login_failure", "file_upload", "file_download"],
                   "oneCat": ["files"], "oneAct": []}


# ---- saved searches -------------------------------------------------------------------------------

SAVED = VOCABULARY + _fn("emptyFilters") + _fn("savedFilters") + _fn("stateFromSaved")


def test_a_saved_search_loads_as_the_state_it_was_saved_from():
    out = _node(SAVED + """
const cases = [
  [{ kind: '30d', from: null, to: null }, Object.assign(emptyFilters(), { cat: ['sign_in'], status: ['failed'], user: 'alex', userMatch: 'exact' })],
  [{ kind: 'custom', from: '2026-09-20T00:00:00.000Z', to: null }, Object.assign(emptyFilters(), { noAccount: true, ip: '203.0.113.7', q: 'x' })],
  [{ kind: 'all', from: null, to: '2026-09-01T00:00:00.000Z' }, Object.assign(emptyFilters(), { vault: 'f00d', tcId: '7c', tcName: 'Acme', ch: ['sftp'], act: ['login_failure'] })],
];
console.log(JSON.stringify(cases.map(([range, f]) => {
  const saved = savedFilters(range, f);
  const back = stateFromSaved(JSON.parse(JSON.stringify(saved)));
  return { saved, range: back.range, same: JSON.stringify(back.f) === JSON.stringify(f) };
})));
""")
    assert [c["same"] for c in out] == [True, True, True]
    assert out[0]["range"] == {"kind": "30d", "from": None, "to": None}
    assert out[1]["range"] == {"kind": "custom", "from": "2026-09-20T00:00:00.000Z", "to": None}
    assert out[2]["range"] == {"kind": "all", "from": None, "to": "2026-09-01T00:00:00.000Z"}
    # A vault is saved by its id: a saved search is stored in the clear and never holds a vault name.
    assert out[2]["saved"]["vault_id"] == "f00d" and "vault" not in out[2]["saved"]


def test_a_suggested_name_never_holds_a_vault_name():
    out = _node(VOCABULARY + _fn("emptyFilters") + _fn("plusMore") + _fn("channelLabel") + """
const actionLabel = (n) => n, catLabel = (k) => k, customShort = () => '';
const S = { range: { kind: '7d' }, f: Object.assign(emptyFilters(), { status: ['failed'], user: 'alex', vault: 'f00d' }) };
""" + _fn("suggestName") + "console.log(JSON.stringify(suggestName()));")
    assert out == "Failed or refused · alex · one vault"


# ---- where a time range starts ------------------------------------------------------------------

def test_a_preset_starts_on_its_first_whole_bucket_in_the_viewers_zone():
    """24 h from the top of the hour 23 hours ago, 7 d from the six-hour block 27 blocks ago, 30 d from
    midnight 29 days ago: the band then has exactly 24, 28 and 30 columns, the last one partial."""
    out = _node(_fn("presetStart") + """
const at = (s) => new Date(s).getTime();
const now = at('2026-09-28T10:37:12+03:00');
const late = at('2026-11-10T10:37:12+02:00');           // winter time; the start is in summer time
console.log(JSON.stringify(['24h', '7d', '30d'].map((k) => presetStart(k, now).toISOString())
  .concat([presetStart('30d', late).toISOString()])));
""", tz="Europe/Athens")
    assert out == ["2026-09-27T08:00:00.000Z",     # 11:00 local, 27 Sep
                   "2026-09-21T09:00:00.000Z",     # 12:00 local, 21 Sep
                   "2026-08-29T21:00:00.000Z",     # midnight local, 30 Aug
                   "2026-10-11T21:00:00.000Z"]     # midnight local, 12 Oct, still summer time


def test_the_chart_ceiling_is_a_round_number():
    out = _node(_fn("niceCeil") + "console.log(JSON.stringify([0, 1, 2, 3, 7, 10, 11, 312, 999, 1001].map(niceCeil)));")
    assert out == [1, 1, 2, 5, 10, 10, 20, 500, 1000, 2000]


def test_a_vault_list_that_arrives_after_a_sign_out_is_dropped():
    """The list is read with the session that asked. If that person signs out and someone else signs in
    on the same tab before it arrives, it must not become the next person's list: a vault chip is named
    from it."""
    out = _node(_fn("vaultList") + """
let answer;
const apiRequest = () => new Promise((resolve) => { answer = resolve; });
let S = { vaultList: null };
(async () => {
  const pending = vaultList();
  S = { vaultList: null };                      // signed out, and the next person's page began
  answer([{ id: 'v1', name: 'Payroll' }]);
  const got = await pending;
  const again = vaultList();
  answer([{ id: 'v2', name: 'Mine' }]);
  const own = (await again).map((v) => v.name);
  console.log(JSON.stringify({ got, kept: S.vaultList && S.vaultList.map((v) => v.name), own }));
})();
""")
    assert out == {"got": [], "kept": ["Mine"], "own": ["Mine"]}


# The page's reads (get), with a fetch the test answers when it chooses, and a sign-out (a new state, S) made while
# a read is on its way. The outcome of each read: "data", "threw: <status>", or "pending" (it never settles).
READ = AUTH_HEADERS + _fn("dropped") + _fn("get") + """
class RequestError extends Error { constructor(m, s, d) { super(m); this.status = s; this.detail = d; } }
const SEARCHES = {};
const API_BASE = '';
let authToken = 't';
const typedIn = () => false;
const unlockHeader = () => ({});
const caseHeader = () => ({});
const calls = { app: 0, json: 0, refused: 0 };
const refused = () => { calls.refused++; };
let S = { name: 'first' };
let answer, appAnswer, appRefusal;
const fetch = () => new Promise((resolve, reject) => { answer = { resolve, reject }; });
const apiRequest = () => { calls.app++; return new Promise((resolve, reject) => { appAnswer = resolve; appRefusal = reject; }); };
const reply = (status, body, onRead) => ({ status, ok: status >= 200 && status < 300,
  json: () => { calls.json++; if (onRead) onRead(); return Promise.resolve(body); } });
const outcome = (p) => Promise.race([
  p.then(() => 'data', (e) => 'threw: ' + (e.status || e.message)),
  new Promise((r) => setTimeout(() => r('pending'), 50)),
]);
"""


@pytest.mark.parametrize("case, want", [
    ("answered after a sign-out", {"got": "pending", "app": 0, "json": 0}),
    ("refused after a sign-out", {"got": "pending", "app": 0, "json": 0}),
    ("failed after a sign-out", {"got": "pending", "app": 0, "json": 0}),
    ("signed out while it was read", {"got": "pending", "app": 0, "json": 1}),
    ("its refusal signs the page out", {"got": "threw: Session expired. Please log in again.", "app": 1, "json": 0}),
    ("answered", {"got": "data", "app": 0, "json": 1}),
    ("refused", {"got": "threw: 401", "app": 1, "json": 0}),
    ("forbidden", {"got": "threw: 403", "app": 0, "json": 1}),
])
def test_a_read_answered_after_a_sign_out_is_dropped(case, want):
    """An answer to a read made before a sign-out, or its failure, is drawn for nobody: the read never settles, and
    a refusal is not handed to the app's sign-in handling with the next person's session. The counters the list,
    the summary and the Now panel compare their answers with start again at each sign-out, so only this tells the
    first person's answer from the next person's. The controls: a read of the same person settles as before (an
    answer, a 401, a 403), and so does a read whose refusal itself ends the session: the app's own request
    (apiRequest) signs the page out and then throws, and the read passes that failure on, as it did before."""
    out = _node(READ + """
const signOut = () => { S = { name: 'next' }; };
(async () => {
  const p = get('/activity/events?range=7d');
  const CASE = %s;
  if (CASE === 'answered after a sign-out') { signOut(); answer.resolve(reply(200, { events: [] })); }
  if (CASE === 'refused after a sign-out') { signOut(); answer.resolve(reply(401, {})); }
  if (CASE === 'failed after a sign-out') { signOut(); answer.reject(new TypeError('Failed to fetch')); }
  if (CASE === 'signed out while it was read') answer.resolve(reply(200, { events: [] }, signOut));
  if (CASE === 'its refusal signs the page out') {
    // As apiRequest does with a refusal of the session the tab still holds: it signs the page out, then throws.
    answer.resolve(reply(401, {}));
    await new Promise((r) => setTimeout(r, 0));
    signOut();
    appRefusal(new Error('Session expired. Please log in again.'));
  }
  if (CASE === 'answered') answer.resolve(reply(200, { events: [] }));
  if (CASE === 'refused') { answer.resolve(reply(401, {})); await new Promise((r) => setTimeout(r, 0)); appAnswer(); }
  if (CASE === 'forbidden') answer.resolve(reply(403, { detail: 'Not allowed' }));
  const got = await outcome(p);
  console.log(JSON.stringify({ got, app: calls.app, json: calls.json }));
})();
""" % json.dumps(case))
    assert out == want


# A step to the next event (Older, Newer, the keys) across a page's edge, whose read of the next page is held, and
# the page's sign-out (resetActivity) as it is shipped.
RESET = JS[JS.index("    window.resetActivity = function resetActivity() {"):]
RESET = RESET[:RESET.index("\n    };\n") + 7]
STEP = """
const window = {};
const page = (ids, n, pages) => ({ rows: ids.map((id) => ({ id })), selectedId: null, page: n, pages, pageSize: '25',
  detail: null, blocked: null });
let S = page(['a', 'b'], 1, 2);
const selected = [];
let reads = 0;
const select = (id) => { selected.push(id); S.selectedId = id; };
const indexOfSelected = () => S.rows.findIndex((r) => r.id === S.selectedId);
const focusInList = () => false;
const gotoPage = () => { reads++; return new Promise(() => {}); };   // its read made before a sign-out: dropped
const loadMore = gotoPage;
const listParams = () => new URLSearchParams();
const get = () => new Promise(() => {});
const renderDetail = () => {}, renderSelection = () => {}, writeHash = () => {}, announce = () => {};
const positionText = () => '';
const showError = () => {};
const $ = () => null;
const stopTimers = () => {}, closePanel = () => {}, closeMenu = () => {}, closeOnline = () => {};
const unblock = () => {}, setPausedButton = () => {};
let phonePushed = false, exporting = null, chartUi = null, wired = false;
const UNLOCKS = new Map();
const P = {};
const freshState = () => page([], 1, null);
""" + _line("let stepping") + _fn("step") + RESET


@pytest.mark.parametrize("case, want", [
    ("the next person steps after a sign-out", {"selected": ["y"], "reads": 1}),
    ("a second step while the first is on its way", {"selected": [], "reads": 1}),
])
def test_a_step_on_its_way_at_a_sign_out_does_not_hold_up_the_next_persons_steps(case, want):
    """One step at a time: a second step while one is on its way does nothing (the control). A step whose read is
    on its way at a sign-out never comes back (its answer is dropped), so the sign-out frees the next person's steps:
    without that, Older, Newer and the keys would do nothing for them until the page was loaded again."""
    out = _node(STEP + """
(async () => {
  S.selectedId = 'b';                        // the last event of the page
  step(1);                                   // onto the next page: its read is on its way
  await new Promise((r) => setTimeout(r, 0));
  if (%s === 'the next person steps after a sign-out') {
    window.resetActivity();
    S = page(['x', 'y'], 1, 1);              // the next person's list
    S.selectedId = 'x';
  } else {
    S.selectedId = 'a';
  }
  step(1);
  await new Promise((r) => setTimeout(r, 0));
  console.log(JSON.stringify({ selected, reads }));
})();
""" % json.dumps(case))
    assert out == want


def test_a_vault_receipt_that_comes_back_after_a_sign_out_is_not_kept():
    """A vault's names unlocked with its password: the receipt is kept for the reads that follow, but not when the
    person signed out while it was on its way (the next person's reads would carry it)."""
    out = _node(_fn("dropped") + _fn("unlockVault") + """
const UNLOCKS = new Map();
let answer;
let reloads = 0;
const apiRequest = () => new Promise((resolve) => { answer = resolve; });
const reloadAfterUnlock = async () => { reloads++; };
let S = { name: 'first' };
const outcome = (p) => Promise.race([p.then(() => 'done', () => 'threw'), new Promise((r) => setTimeout(() => r('pending'), 50))]);
(async () => {
  const late = unlockVault('v1', 'pw');
  S = { name: 'next' };                          // signed out while the receipt was on its way
  answer({ receipt: 'r1', expires_at: new Date(Date.now() + 60000).toISOString() });
  const lateOut = await outcome(late);
  const kept = Array.from(UNLOCKS.keys());
  const own = unlockVault('v2', 'pw');
  answer({ receipt: 'r2', expires_at: new Date(Date.now() + 60000).toISOString() });
  const ownOut = await outcome(own);
  console.log(JSON.stringify({ lateOut, kept, ownOut, after: Array.from(UNLOCKS.keys()), reloads }));
})();
""")
    assert out == {"lateOut": "pending", "kept": [], "ownOut": "done", "after": ["v2"], "reloads": 1}


# ---- the band's total and the list's -------------------------------------------------------------

RECONCILE = _line("let reconcileTimer") + _fn("reconcileTotals") + """
const timers = [];
const setTimeout = (fn, ms) => { timers.push({ fn, ms }); return timers.length; };
const reads = [];
const loadBand = (live) => { reads.push(live); };
let S = { band: { total: 100, fresh_seconds: 3.2 }, listLoaded: true, total: 101, f: { time: null },
          paused: false, active: true };
"""


def test_a_band_behind_the_list_is_read_again_once_the_server_counts_afresh():
    """A row written just after the shared band was counted: the list says 101, the band 100. The band is
    read again once, when the server's counts are fresh, and not again for the same pair of totals."""
    out = _node(RECONCILE + """
reconcileTotals();
const first = timers.map((t) => t.ms);
reconcileTotals();                                  // a timer is waiting: nothing more
timers[0].fn();                                     // it fires
S.band = { total: 100, fresh_seconds: 0 };          // the same stale count came back
reconcileTotals();                                  // the same pair: not read a third time
const afterSame = timers.length;
S.total = 102;                                      // a new row: a new pair
reconcileTotals();
S.f.time = { from: 'a', to: 'b' };                   // a time on the chart: the totals differ on purpose
S.total = 103;
reconcileTotals();
console.log(JSON.stringify({ first, afterSame, timers: timers.length, reads, last: timers[timers.length - 1].ms }));
""")
    assert out == {"first": [3450], "afterSame": 1, "timers": 2, "reads": [True], "last": 250}


def test_equal_totals_ask_for_nothing():
    out = _node(RECONCILE + """
S.total = 100;
reconcileTotals();
console.log(JSON.stringify({ timers: timers.length }));
""")
    assert out == {"timers": 0}


def test_the_server_operator_is_named_so_not_by_its_internal_name():
    out = _node(_fn("whoText") + """
console.log(JSON.stringify({
    host: whoText({ host_operator: true, username: 'operator@host', channel: 'unknown' }),
    person: whoText({ username: 'alice', channel: 'web' }),
}));
""")
    assert out["host"]["text"] == "Server operator" and out["host"]["quiet"] is True
    assert "operator@host" in out["host"]["title"]
    assert out["person"] == {"text": "alice", "quiet": False}


# ---- the Sign-ins panel ---------------------------------------------------------------------------

SIGN_INS = ("".join(_line(head) for head in ("const $ =", "const SVGNS =", "const nf ="))
            + "".join(_fn(n) for n in ("el", "icon", "svg", "button", "plural", "panelHead", "plotState", "focusKeyIn",
                                       "refocus", "roving", "setRoving", "outcomeActions", "outcomeChosen",
                                       "renderSignInPanel")))


def test_each_sign_in_row_says_what_it_counts():
    """The Sign-ins panel's rows, Signed in, Failed and Locked out, each say on hover what they count: Failed counts
    sign-ins through a provider that were refused as well as wrong passwords, codes and passkeys."""
    out = _node("""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const panel = document.createElement('div'); panel.id = 'act-p-signin'; document.body.appendChild(panel);
const panelFiltered = () => false, toggleOutcome = () => {}, loadBand = () => {};
let S = { band: { sign_ins: { succeeded: 7, failed: 3, locked: 1 } }, f: { act: [] },
          outcomes: { succeeded: ['login_success'], failed: ['login_failure', 'second_factor_failed', 'sso_sign_in_refused'],
                      locked: ['account_auto_locked'] } };
""" + SIGN_INS + """
renderSignInPanel();
console.log(JSON.stringify(panel.querySelectorAll('.act-signin-row').map((b) => [b.textContent, b.getAttribute('title')])));
""")
    assert out == [
        ["Signed in7", "Signed in: 7. Click to filter."],
        ["Failed3", "Failed: 3. Wrong passwords and codes, refused passkeys, refused sign-ins through a provider, and "
                    "any other refused sign-in. Click to filter."],
        ["Locked out1", "Automatic lockouts after failed sign-ins, from one address or for the whole account."],
    ]


# ---- a pause stops every read the page has armed -------------------------------------------------

PAUSE = _line("let reconcileTimer = null, reconciledFor = null;") + _fn("reconcileTotals") + _line(
    "let bandTimer = null, bandFirst = 0;") + _fn("setPaused")
PAUSE_STUBS = """
const S = { band: { total: 5, fresh_seconds: 2 }, listLoaded: true, total: 7, f: {}, paused: false, active: true };
const timers = new Map(); let next = 1;
const setTimeout = (fn) => { const id = next++; timers.set(id, fn); return id; };
const clearTimeout = (id) => { timers.delete(id); };
const calls = { band: 0 };
// A read of the band that finds it still disagreeing with the list asks the reconcile again, as applyBand does.
const loadBand = () => { calls.band++; reconcileTotals(); };
const setPausedButton = () => {}, catchUp = () => {}, loadNow = () => {}, flushHeldSoon = () => {};
const renderLive = () => {};
"""


def test_a_pause_cancels_the_second_read_of_the_band_it_found_armed():
    """The band and the list disagree, so the page arms one more read of the band; a pause before it runs cancels
    it, and the band's numbers stay as they were while paused. Resumed, the page reads the band at once, and as
    the two still disagree, it arms the second read again: the cancelled one never happened."""
    out = _node(PAUSE_STUBS + PAUSE + """
reconcileTotals();
const armed = timers.size;
setPaused(true);
const leftArmed = timers.size;
for (const fn of [...timers.values()]) fn();
const whilePaused = calls.band;
setPaused(false);
process.stdout.write(JSON.stringify({ armed, leftArmed, whilePaused, resumed: calls.band - whilePaused,
                                      armedAgain: timers.size }));
""")
    assert out == {"armed": 1, "leftArmed": 0, "whilePaused": 0, "resumed": 1, "armedAgain": 1}, out


# ---- a read of the list the band asks for while rows wait behind the pill --------------------------------------

# The band's answer (applyBand), the read of the list (reloadList) and the held rows, as shipped, with a clock the
# test sets and reads of the list the test answers when it chooses. The list was read at 11:57 from the start of the
# last 7 days then; the band is answered at 12:00:05, when the range starts a block (six hours) later.
REREAD = VOCABULARY + "".join(_fn(n) for n in (
    "iso", "presetStart", "rangeBounds", "rangeBoundsFor", "listStartMoved", "rereadForBand", "applyBand",
    "clearHeld", "reloadList")) + """
let NOW = Date.parse('2026-12-09T11:57:00Z');
Date.now = () => NOW;
const asked = [];                                   // where each read of the list started (from_date)
let answers = [];
const get = (path) => new Promise((resolve) => {
  const q = new URLSearchParams(path.split('?')[1]);
  if (q.has('limit')) asked.push(q.get('from_date'));         // not the check that the detail's event still matches
  answers.push(resolve);
});
const listParams = () => {
  const p = new URLSearchParams();
  const b = rangeBounds();
  if (b.from) p.set('from_date', b.from);
  return p;
};
const detailCheckParams = () => new URLSearchParams();
const document = { dispatchEvent() {} };
if (typeof CustomEvent === 'undefined') {
  globalThis.CustomEvent = class { constructor(t, i) { this.detail = i && i.detail; } };
}
const renderBand = () => {}, renderPanelState = () => {}, reconcileTotals = () => {}, renderPill = () => {};
const setBusy = () => {}, writeHash = () => {}, noteNewest = () => {}, renderListError = () => {};
const renderList = () => {}, afterListRead = () => {}, paintNew = () => {};
const settle = () => new Promise((r) => setImmediate(r));
const OLD = '2026-12-02T12:00:00.000Z', NEW = '2026-12-02T18:00:00.000Z';
let S = { active: true, blocked: null, range: { kind: '7d', from: null, to: null }, f: { time: null }, band: null,
          bandFrom: null, bandReread: false, now: null, listSeq: 0, pageSize: '50', page: 1, detailOpen: true,
          selectedId: 'r1', rows: [], listFromUsed: OLD, held: [], heldExtra: 0, heldBurst: false,
          heldIds: new Set(), newMarks: new Map() };
const bandAfterTheBlock = () => {
  NOW = Date.parse('2026-12-09T12:00:05Z');
  applyBand({ range: '7d', from: '2026-12-02T18:00:00+00:00' }, presetStart('7d').getTime());
};
const answer = () => {                              // the reads on their way, each answered with no rows
  const now = answers;
  answers = [];
  now.forEach((resolve) => resolve({ events: [], total: 0, pages: 1 }));
};
const told = () => console.log(JSON.stringify({ asked, waiting: S.bandReread }));
"""


@pytest.mark.parametrize("held, want", [
    ("nothing", {"asked": ["2026-12-02T18:00:00+00:00"], "waiting": False}),
    ("rows behind the pill", {"asked": [], "waiting": True}),
    ("a burst only counted", {"asked": [], "waiting": True}),
])
def test_the_bands_read_of_the_list_waits_while_rows_are_held(held, want):
    """The band says the range starts a block later: with nothing held the list is read again from there at once;
    with rows held behind the pill, rows fetched or only counted (a burst), the read waits."""
    out = _node(REREAD + """
const HELD = %s;
if (HELD === 'rows behind the pill') S.held = [{ id: 'n1' }];
if (HELD === 'a burst only counted') { S.heldBurst = true; S.heldExtra = 120; }
bandAfterTheBlock();
told();
""" % json.dumps(held))
    assert out == want


def test_a_read_of_the_list_that_lands_meanwhile_makes_the_bands_read_once_no_row_is_held():
    """A read of the list from the old start is on its way when a row is held and the band, answered after the block
    started, waits for it. That read drops the held row when it lands (as every read of the list does), and the
    band's read is made then: the list does not stay on the old start until the next row comes."""
    out = _node(REREAD + """
(async () => {
  reloadList();                                     // from 11:57's start
  S.held = [{ id: 'n1' }];
  bandAfterTheBlock();
  const before = asked.length;
  answer();
  await settle();
  console.log(JSON.stringify({ before, asked, waiting: S.bandReread, held: S.held.length }));
})();
""")
    assert out == {"before": 1, "asked": ["2026-12-02T12:00:00.000Z", "2026-12-02T18:00:00+00:00"],
                   "waiting": False, "held": 0}


def test_a_read_of_the_list_from_the_new_start_made_meanwhile_is_not_made_twice():
    """While the band's read waits, the reader changes the list (a filter, a page size): that read starts where the
    range starts now, so when it lands the band's read is not made again."""
    out = _node(REREAD + """
(async () => {
  S.held = [{ id: 'n1' }];
  bandAfterTheBlock();
  reloadList();
  answer();
  await settle();
  told();
})();
""")
    assert out == {"asked": ["2026-12-02T18:00:00+00:00"], "waiting": False}


def test_held_rows_going_in_make_no_read_of_the_list_that_no_band_answer_asked_for():
    """The band, answered at 11:57, starts where the list was read from. A row is held, and the page's own clock
    passes the block's start (so its own start is newer now) before any answer of the band says so. When the held row
    goes in, the list is not read again: only an answer of the band asks for that read."""
    out = _node(REREAD + """
applyBand({ range: '7d', from: '2026-12-02T12:00:00+00:00' }, presetStart('7d').getTime());
const moved = listStartMoved();
S.held = [{ id: 'n1' }];
NOW = Date.parse('2026-12-09T12:00:05Z');
const movedNow = listStartMoved();
S.held = [];
rereadForBand();
console.log(JSON.stringify({ moved, movedNow, asked, waiting: S.bandReread }));
""")
    assert out == {"moved": False, "movedNow": True, "asked": [], "waiting": False}


# ---- an event of a compliance case the server withholds from this viewer ----------------------------

WITHHELD = """
class Node { constructor(tag, cls, text) { this.tag = tag; this.cls = cls || ''; this.text = text == null ? '' : String(text);
                                           this.kids = []; this.dataset = {}; this.classList = { add() {} }; }
    set textContent(v) { this.text = v; } get textContent() { return this.text + this.kids.map((k) => k.textContent).join(' '); }
    appendChild(k) { this.kids.push(k); return k; } append(...k) { this.kids.push(...k); } }
const el = (tag, cls, text) => new Node(tag, cls, text);
const document = { createDocumentFragment: () => new Node('#fragment') };
const section = (title) => { const sec = el('section'), dl = el('dl'); sec.append(el('h4', '', title), dl); return { sec, dl }; };
const field = (dl, name, value) => dl.append(el('dt', '', name), value instanceof Node ? value : el('dd', '', value));
const toDate = (t) => (t ? new Date(t) : null), timeText = () => '10:00:00', utcText = (t) => t, fullWhen = () => 'today';
const isBad = () => false, auditStatusBadge = () => 'secondary', statusLabel = (s) => String(s);
const channelLabel = (c) => String(c), midEllipsis = (t) => t, namesText = () => '', recordedUnder = () => null;
const button = (cls) => el('button', cls), window = {};
const withheld = { id: 'e1', timestamp: '2026-12-22T10:00:00+00:00', label: 'Compliance event', category: 'compliance',
                   severity: 'info', username: null, status: null, channel: null, ip_address: null, details: null,
                   action: null, names: {}, withheld: true };
"""


def test_a_withheld_event_is_drawn_with_its_label_and_its_time_and_nothing_made_up():
    """The server says that there was a compliance event and when. The row and the detail add no "Unknown", no "no
    account" and no status, which would read as facts about the event."""
    code = (_line("const NOT_SHOWN =") + "".join(_fn(n) for n in (
        "whoText", "statusNode", "ruleClass", "tableRow", "cardRow", "titleWithBadge", "whenSection", "detailBody")))
    out = _node(WITHHELD + code + """
const cells = tableRow(withheld).kids.map((k) => k.textContent.trim());
console.log(JSON.stringify({ cells, who: whoText(withheld), card: cardRow(withheld).textContent.replace(/\\s+/g, ' '),
    title: titleWithBadge('h3', 'x', withheld).textContent.trim(),
    detail: detailBody(withheld).textContent.replace(/\\s+/g, ' ').trim() }));
""")
    assert out["cells"] == ["10:00:00", "Compliance event", "\u2014", "\u2014", "", ""]
    assert out["who"] == {"text": "\u2014", "quiet": True, "title": "Not shown to you"}
    assert out["title"] == "Compliance event"
    assert "Compliance event" in out["card"] and "Not shown to you" in out["card"]
    assert out["detail"].startswith("The details of this event are not shown to you. When")
    for word in ("Unknown", "account", "Stored", "Status", "Who", "undefined", "null"):
        assert word not in out["detail"] and word not in out["card"], word
