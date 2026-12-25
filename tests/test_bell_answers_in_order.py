"""The bell shows the newest answer, whatever order the answers come in (static/js/app.js, the SHIPPED functions run
under Node, with answers that come when the test says so).

The list is asked for by the count once a minute, by every push and when the panel opens, so two questions can be on
their way at once. The older answer came last and took the place of the newer one: a new notice left the list again, the
number went back, and a notice that had just been read was new again. Now:

  * an answer that was asked for before the one that is shown changes nothing, and tells nothing;
  * what the person did meanwhile (read, all read, removed) stays, and the list is asked for once more where no later
    question is on its way, for what the answer held besides.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _between(start: str, end: str) -> str:
    assert APP.count(start) == 1, start
    at = APP.index(start)
    return APP[at:APP.index(end, at)]


SHIPPED = "\n".join((
    _between("let notifItems = [];", "// Map a server-supplied notification target"),
    _between("async function loadNotifications() {", "function startNotifPoll() {"),
    _between("async function markNotifRead(id) {", "// Wipe the bell state on logout"),
    _between("function resetNotifications() {", "// ======="),
))

HARNESS = """
let authToken = 'signed in';
const waiting = [], told = [], asked = [];
const window = { Live: { seen() {}, chime() {}, news(one) { told.push(one.text); } } };
const document = { querySelector: () => null, querySelectorAll: () => [], getElementById: () => null };
const parseServerTime = (text) => new Date(text);
const renderNotifications = () => {}, updateNotifBadge = () => {}, stopNotifPoll = () => {};
const forgetPageMessages = () => {}, onNotifClick = () => {};
const apiRequest = (path) => { asked.push(path.replace('/notifications', ''));
    return new Promise((yes, no) => waiting.push({ yes, no })); };
const settle = () => new Promise((done) => setTimeout(done, 0));
// The answer to the question at this place in the row of those that wait.
const answer = async (what, place = 0) => { waiting.splice(place, 1)[0].yes(what); await settle(); };
const notice = (minute, read = false) => ({ id: `n${minute}`, type: 'info', title: `notice ${minute}`, is_read: read,
    created_at: `2026-12-24T10:0${minute}:00Z` });
const list = (...those) => ({ notifications: those, unread_count: those.filter((n) => !n.is_read).length });
const shows = () => [notifItems.map((n) => n.id + (n.is_read ? ' read' : '')), notifUnread];
"""


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = f"{HARNESS}\n{SHIPPED}\n(async () => {{\n{body}\n}})();"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


FIRST = """
loadNotifications();
await answer(list(notice(1)));
"""


def test_an_older_answer_that_comes_last_changes_nothing_and_tells_nothing():
    """(mutation: take every answer as it comes -> red.)"""
    out = _node(FIRST + """
loadNotifications(); loadNotifications();
await answer(list(notice(2), notice(1)), 1);
const newer = shows();
await answer(list(notice(1)));
const after = shows();
loadNotifications();
await answer(list(notice(2), notice(1)));
console.log(JSON.stringify({ newer, after, told, left: waiting.length }));
""")
    assert out["after"] == out["newer"] == [["n2", "n1"], 2]
    assert out["told"] == ["notice 2"], "told once"
    assert out["left"] == 0


def test_answers_in_their_order_are_all_shown():
    """The control. (mutation: only the last question counts -> red: a slow line would never show anything.)"""
    out = _node(FIRST + """
loadNotifications(); loadNotifications();
await answer(list(notice(2), notice(1)));
const first = shows();
await answer(list(notice(3), notice(2), notice(1)));
console.log(JSON.stringify({ first, second: shows(), told }));
""")
    assert out == {"first": [["n2", "n1"], 2], "second": [["n3", "n2", "n1"], 3], "told": ["notice 2", "notice 3"]}


@pytest.mark.parametrize("does, shown, then", [
    ("markNotifRead('n1')", [["n2", "n1 read"], 1], "notice(3), notice(2), notice(1, true)"),
    ("markAllNotifRead()", [["n2 read", "n1 read"], 0], "notice(3), notice(2, true), notice(1, true)"),
    ("dismissNotif('n1')", [["n2"], 1], "notice(3), notice(2)"),
], ids=["read", "all read", "removed"])
def test_what_the_person_did_is_not_undone_by_an_answer_from_before_it(does, shown, then):
    """The answer held a new notice too, so the list is asked for once more. (mutations: what the person does does not
    count, or no second question -> red.)"""
    out = _node(f"""
loadNotifications();
await answer(list(notice(2), notice(1)));
loadNotifications();
const done = {does};
await answer({{}}, 1);
await done;
const did = shows();
await answer(list(notice(3), notice(2), notice(1)));
const stands = shows();
const questions = asked.length;
await answer(list({then}));
console.log(JSON.stringify({{ did, stands, questions, newest: shows()[0][0], told, left: waiting.length }}));
""")
    assert out["did"] == out["stands"] == shown
    assert out["questions"] == 4, "two lists, what the person did, and the list once more"
    assert out["newest"] == "n3" and out["told"] == ["notice 3"] and out["left"] == 0


def test_a_notice_that_comes_while_all_are_marked_read_stays_new():
    """(mutation: every notice of the list is marked, also one that was not there -> red.)"""
    out = _node(FIRST + """
const done = markAllNotifRead();
loadNotifications();
await answer(list(notice(2), notice(1, true)), 1);
await answer({});
await done;
console.log(JSON.stringify({ shows: shows(), told, left: waiting.length }));
""")
    assert out == {"shows": [["n2", "n1 read"], 1], "told": ["notice 2"], "left": 0}


def test_no_second_question_where_a_later_one_is_on_its_way():
    out = _node(FIRST + """
loadNotifications();
const done = markNotifRead('n1');
await answer({}, 1);
await done;
loadNotifications();
await answer(list(notice(1)));
const stands = shows();
await answer(list(notice(2), notice(1, true)));
console.log(JSON.stringify({ stands, end: shows(), asked: asked.length, left: waiting.length }));
""")
    assert out == {"stands": [["n1 read"], 0], "end": [["n2", "n1 read"], 1], "asked": 4, "left": 0}


def test_a_change_that_failed_counts_for_nothing():
    out = _node(FIRST + """
loadNotifications();
const done = markNotifRead('n1');
waiting.splice(1, 1)[0].no(new Error('refused'));
await done;
await answer(list(notice(2), notice(1)));
console.log(JSON.stringify({ shows: shows(), left: waiting.length }));
""")
    assert out == {"shows": [["n2", "n1"], 2], "left": 0}


def test_the_count_alone_asks_for_the_list_and_writes_nothing():
    """A number from before a notice was read differs from what is shown: the list is asked for, and says how it is.
    (mutation: show the number that came -> red.)"""
    out = _node(FIRST + """
refreshNotifUnread();
const done = markNotifRead('n1');
await answer({}, 1);
await done;
await answer({ count: 1 });
const meanwhile = shows();
await answer(list(notice(1, true)));
console.log(JSON.stringify({ meanwhile, end: shows(), asked: asked.slice(-1), left: waiting.length }));
""")
    assert out == {"meanwhile": [["n1 read"], 0], "end": [["n1 read"], 0], "asked": ["?limit=20"], "left": 0}
