"""On the Decoys card an administrator marks a detection expected and removes an entry (static/js/settings-decoys.js):
the detections' alerts not resolved are listed, newest first and bounded, each with "Mark expected" when it recorded a
field to match; the form marks one from an alert (the fields ticked) or by hand (a detector, fields and values); each
entry in force has "Remove". The list and the controls show only where GET /detection/alerts answered, whose guard
is the adding's and the removing's, so they follow the API's permission rather than the card's. The functions are the
SHIPPED ones, lifted out of the script verbatim and run under Node with a small stand-in for the page; what the browser
draws is the UI lane.
"""
import inspect
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "static" / "js" / "settings-decoys.js").read_text(encoding="utf-8")

# A stand-in for the page: elements that keep their children, text, id and listeners; getElementById finds those put
# in; a click or a submit runs the listeners.
PAGE = """
const known = {};
function node(tag) {
    return { tag, id: '', className: '', textContent: '', children: [], listeners: {}, value: '', checked: false,
             appendChild(c) { this.children.push(c); return c; },
             replaceChildren() { this.children = []; },
             after(other) { known[other.id] = other; this.next = other; },
             remove() { delete known[this.id]; this.removed = true; },
             addEventListener(kind, fn) { (this.listeners[kind] = this.listeners[kind] || []).push(fn); },
             fire(kind) { (this.listeners[kind] || []).forEach((fn) => fn({ preventDefault() {} })); } };
}
const document = { createElement: node, getElementById: (id) => known[id] || null };
// people.js, which is not under test here.
const People = { name: (username) => Object.assign(node('span'), { textContent: username }) };
function text(n) { let out = n.textContent; n.children.forEach((c) => { out += text(c); }); return out; }
function all(n, test, out) { if (test(n)) out.push(n); n.children.forEach((c) => all(c, test, out)); return out; }
function buttons(n) { return all(n, (c) => c.tag === 'button', []); }
function button(n, label) { return buttons(n).find((b) => b.textContent === label); }
function rows(n, out) {
    if (n.tag === 'tr') { const row = []; n.children.forEach((c) => row.push(text(c))); out.push(row); }
    n.children.forEach((c) => rows(c, out));
    return out;
}
let rendered = 0;
function render() { rendered += 1; }
const toasts = [];
function showToast(message, kind) { toasts.push([kind, message]); }
"""

FUNCTIONS = ("el", "byId", "when", "matchText", "canWrite", "renderWriting", "fieldValue", "daysValue", "alertBody",
             "manualBody", "renderForm", "renderAlerts", "renderExpected", "addExpected", "removeExpected")

ALERT = {"id": "a1", "detector": "decoy_read", "label": "A decoy was read", "severity": "warning",
         "at": "2026-12-01T08:03:00+00:00", "fields": {"decoy_id": "env-decoy", "route": "/r"}, "markable": True}
BARE = {"id": "a2", "detector": None, "label": None, "severity": "warning", "at": "2026-12-01T08:02:00+00:00",
        "fields": {}, "markable": False}
# A missing heartbeat's alert: what it recorded (its event, which says whose heartbeat) is shown, and nothing can be
# drawn from it to match (the server sends markable false).
BEAT = {"id": "a3", "detector": "heartbeat", "label": "A server process stopped beating", "severity": "warning",
        "at": "2026-12-01T08:01:00+00:00", "fields": {"event": "sftp_heartbeat_missing"}, "markable": False}
ENTRY = {"id": "e 1/x", "detector": "decoy_read", "label": "A decoy was read", "match": {"decoy_id": "env-decoy"},
         "reason": "r", "created_by": "ada", "created_at": "2026-12-01T08:00:00+00:00",
         "expires_at": "2026-12-31T08:00:00+00:00", "expired": False}


def _fn(name: str) -> str:
    """One function of the script, verbatim, up to its closing brace (an async one too)."""
    for head in (f"\n    function {name}(", f"\n    async function {name}("):
        if head in JS:
            start = JS.index(head) + 1
            return JS[start:JS.index("\n    }\n", start) + 7]
    raise AssertionError(f"{name} is not in the script")


def _run(state: dict, script: str, extra: str = "", stand_in: tuple = ()):
    """Run ``script`` (which prints one JSON line) with the card's functions and ``S`` as ``state``; those named in
    ``stand_in`` are left to ``extra``."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    body = (PAGE + extra + "".join(_fn(name) for name in FUNCTIONS if name not in stand_in)
            + f"const S = Object.assign({{ busy: false, form: null, maxDays: 90, defaultDays: 30, detectors: [], "
            + f"fields: [] }}, {json.dumps(state)});\n"
            + "(async () => {\n" + script + "\n})().catch((e) => { console.log(JSON.stringify({error: String(e)})); });\n")
    done = subprocess.run([node, "-"], input=body, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.strip(), "the harness wrote nothing"
    out = json.loads(done.stdout.strip().splitlines()[-1])
    assert "error" not in out, out
    return out


def test_the_recent_detections_list_shows_each_with_mark_expected_and_counts_the_rest():
    out = _run({"alerts": {"alerts": [ALERT, BARE, BEAT], "more": 3, "cap": 20}}, """
        const list = node('div');
        const box = renderAlerts(list);
        const marks = buttons(box).filter((b) => b.textContent === 'Mark expected');
        marks[0].fire('click');
        console.log(JSON.stringify({id: box.id, same: box === list.next, heading: text(box.children[0]),
            rows: rows(box, []), text: text(box), marks: marks.length, form: S.form, rendered}));
    """)
    assert out["id"] == "decoys-alerts" and out["same"] and out["heading"] == "Recent detections"
    head, first, second, third = out["rows"]
    assert head == ["Detector", "When", "What it recorded", ""]
    assert first[0] == "A decoy was read" and "decoy_id env-decoy" in first[2] and first[3] == "Mark expected"
    # An alert with nothing to match offers no button, and a detector no longer known is said.
    assert second[0] == "A detector no longer known" and second[3] == "Nothing to match"
    # A missing heartbeat's alert says whose heartbeat it is, and offers nothing to mark: the server's flag decides,
    # not whether it recorded a field.
    assert third[0] == "A server process stopped beating" and third[2] == "event sftp_heartbeat_missing"
    assert third[3] == "Nothing to match" and out["marks"] == 1
    assert "and 3 more (the 20 newest are shown; resolve some to see the rest)." in out["text"]
    assert out["form"] == {"mode": "alert", "alert": ALERT} and out["rendered"] == 1


def test_no_more_line_when_every_alert_is_shown_and_an_empty_list_is_said():
    shown = _run({"alerts": {"alerts": [ALERT], "more": 0, "cap": 20}},
                 "console.log(JSON.stringify({text: text(renderAlerts(node('div')))}));")
    assert "more" not in shown["text"]
    empty = _run({"alerts": {"alerts": [], "more": 0, "cap": 20}},
                 "console.log(JSON.stringify({text: text(renderAlerts(node('div')))}));")
    assert empty["text"] == "Recent detectionsNo detection has an alert waiting."


def test_where_the_alerts_were_refused_there_is_no_list_and_no_control():
    """S.alerts null (GET /detection/alerts refused or failed): no list, a list drawn before taken away, and the
    entries shown without Remove or the button that adds one; no error."""
    out = _run({"alerts": None, "expected": [ENTRY]}, """
        const old = node('div'); old.id = 'decoys-alerts'; known['decoys-alerts'] = old;
        const list = node('div');
        const got = renderAlerts(list);
        renderExpected(list);
        const box = list.next;
        console.log(JSON.stringify({got, removed: !!old.removed, gone: !byId('decoys-alerts'), rows: rows(box, []),
            buttons: buttons(box).map((b) => b.textContent)}));
    """)
    assert out["got"] is None and out["removed"] and out["gone"]
    assert out["rows"][0] == ["Detector", "Matches", "Added by", "Added", "Expires"] and out["buttons"] == []


def test_where_the_alerts_answered_each_entry_has_remove_and_one_can_be_added_by_hand():
    out = _run({"alerts": {"alerts": [], "more": 0, "cap": 20}, "expected": [ENTRY]}, """
        const list = node('div');
        renderExpected(list);
        const box = list.next;
        button(box, 'Mark a detection expected').fire('click');
        console.log(JSON.stringify({rows: rows(box, []), buttons: buttons(box).map((b) => b.textContent),
            form: S.form}));
    """)
    assert out["rows"][0][-1] == "" and out["rows"][1][-1] == "Remove"
    assert out["buttons"] == ["Remove", "Mark a detection expected"] and out["form"] == {"mode": "manual"}
    # No entry in force: still the button.
    none = _run({"alerts": {"alerts": [], "more": 0, "cap": 20}, "expected": []}, """
        const list = node('div'); renderExpected(list);
        console.log(JSON.stringify({buttons: buttons(list.next).map((b) => b.textContent)}));
    """)
    assert none["buttons"] == ["Mark a detection expected"]


# The form hands its body to addExpected: a stand-in keeps it.
SENT = "let sent = null;\nasync function addExpected(body) { sent = body; }\n"


def test_what_the_form_sends_from_an_alert_is_its_id_and_the_fields_left_ticked():
    out = _run({"alerts": {"alerts": [ALERT], "more": 0, "cap": 20}, "form": {"mode": "alert", "alert": ALERT}}, """
        const form = renderForm();
        const boxes = all(form, (c) => c.tag === 'input' && c.type === 'checkbox', []);
        const ticked = boxes.map((b) => b.checked);
        boxes[1].checked = false;
        const inputs = all(form, (c) => c.tag === 'input' && c.type !== 'checkbox', []);
        inputs[0].value = '  a rehearsal  ';
        form.fire('submit');
        console.log(JSON.stringify({id: form.id, text: text(form), ticked, sent}));
    """, extra=SENT, stand_in=("addExpected",))
    assert out["id"] == "decoys-expected-form" and out["ticked"] == [True, True]
    assert "Mark expected: A decoy was read" in out["text"]
    assert out["sent"] == {"alert_id": "a1", "fields": ["decoy_id"], "reason": "a rehearsal", "days": 30}


def test_what_the_form_sends_by_hand_is_a_detector_and_the_fields_given_a_value():
    out = _run({"form": {"mode": "manual"}, "detectors": [{"id": "decoy_read", "label": "A decoy was read"},
                                                          {"id": "x", "label": None}],
                "fields": ["decoy_id", "status", "process_args"]}, """
        const form = renderForm();
        button(form, 'Add a field').fire('click');
        button(form, 'Add a field').fire('click');
        const selects = all(form, (c) => c.tag === 'select', []);
        const options = selects[0].children.map((o) => [o.value, o.textContent]);
        selects[0].value = 'x';
        selects[1].value = 'decoy_id'; selects[2].value = 'status'; selects[3].value = 'process_args';
        const inputs = all(form, (c) => c.tag === 'input', []);
        inputs[0].value = 'env-decoy'; inputs[1].value = ' 403 '; inputs[2].value = 'cat  /etc/passwd';
        inputs[3].value = 'why'; inputs[4].value = '7';
        form.fire('submit');
        console.log(JSON.stringify({options, sent}));
    """, extra=SENT, stand_in=("addExpected",))
    assert out["options"] == [["decoy_read", "A decoy was read"], ["x", "x"]]
    assert out["sent"] == {"detector": "x", "match": {"decoy_id": "env-decoy", "status": 403,
                                                      "process_args": ["cat", "/etc/passwd"]},
                           "reason": "why", "days": 7}


def test_a_field_left_empty_is_not_sent_and_days_not_a_number_is_left_to_the_server():
    out = _run({}, """
        console.log(JSON.stringify({
            body: manualBody('d', [['decoy_id', ' '], ['route', '/r'], ['status', '4o4']], ' ', 'ten'),
            alert: alertBody('a', ['route'], null, '')}));
    """)
    assert out["body"] == {"detector": "d", "match": {"route": "/r", "status": "4o4"}, "reason": "", "days": None}
    assert out["alert"] == {"alert_id": "a", "fields": ["route"], "reason": "", "days": None}


ADD_STUBS = """
const calls = [];
let refuse = null;
let loads = 0;
async function load() { loads += 1; }
async function apiRequest(path, options) {
    calls.push([path, options.method, options.body ? JSON.parse(options.body) : null, options.silent]);
    if (refuse) throw new Error(refuse);
    return { expires_at: '2026-12-08T08:00:00+00:00' };
}
let confirmed = true;
const asked = [];
async function showConfirm(message, title, x, label) { asked.push([message, title, label]); return confirmed; }
"""


def test_adding_posts_the_body_and_a_refusal_keeps_the_form_as_filled_in():
    out = _run({"form": {"mode": "manual"}}, """
        const submit = node('button');
        await addExpected({detector: 'd', match: {route: '/r'}, reason: 'r', days: 3}, submit);
        const first = {calls: calls.slice(), form: S.form, busy: S.busy, loads, toasts: toasts.slice()};
        S.form = {mode: 'manual'}; refuse = 'the field route is too long';
        await addExpected({detector: 'd', match: {route: '/r'}, reason: 'r', days: 3}, submit);
        console.log(JSON.stringify({first, form: S.form, busy: S.busy, disabled: submit.disabled, loads,
            toasts}));
    """, extra=ADD_STUBS)
    first = out["first"]
    assert first["calls"] == [["/detection/expected", "POST",
                               {"detector": "d", "match": {"route": "/r"}, "reason": "r", "days": 3}, True]]
    assert first["form"] is None and first["busy"] is False and first["loads"] == 1
    assert first["toasts"][0][0] == "success" and "Marked expected until" in first["toasts"][0][1]
    assert out["form"] == {"mode": "manual"} and out["busy"] is False and out["disabled"] is False
    assert out["loads"] == 1 and out["toasts"][-1] == ["error", "the field route is too long"]


def test_removing_asks_first_and_deletes_the_entry_by_its_id():
    out = _run({}, f"""
        confirmed = false;
        await removeExpected({json.dumps(ENTRY)});
        const declined = calls.length;
        confirmed = true;
        await removeExpected({json.dumps(ENTRY)});
        console.log(JSON.stringify({{declined, calls, asked, loads, busy: S.busy, toasts}}));
    """, extra=ADD_STUBS)
    assert out["declined"] == 0
    assert out["calls"] == [["/detection/expected/e%201%2Fx", "DELETE", None, True]]
    message, title, label = out["asked"][0]
    assert "A decoy was read" in message and "raise alerts and emails again" in message and label == "Remove"
    assert out["loads"] == 1 and out["busy"] is False and out["toasts"] == [["success", "The entry was removed"]]


def test_the_card_reads_the_alerts_and_draws_them_between_the_decoys_and_the_entries():
    load = _fn("load")
    assert "S.alerts = await apiRequest('/detection/alerts', { silent: true });" in load
    assert load.index("'/detection/alerts'") < load.index("render();")
    # A refusal leaves the list and the controls out: S.alerts null, never an error shown.
    assert "S.alerts = null;" in load
    render = _fn("render")
    assert render.index("renderAlerts(box)") < render.index("renderExpected(alerts || box)")


def test_the_alerts_list_has_the_guard_of_adding_and_removing():
    """The controls show where GET /detection/alerts answered: that is only true because its guard is the one adding
    and removing an entry have."""
    from app.api import tripwire_router as routes

    def guard(fn):
        return inspect.signature(fn).parameters["current_user"].default.dependency

    assert guard(routes.list_detection_alerts) is guard(routes.add_expected) is guard(routes.remove_expected)
