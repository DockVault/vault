"""The Users page, when an administrator's deletion of a person is refused because a compliance case keeps the
account (409, ``reason``: held_by_case; app/api/api_server.py delete_user: an open case or a legal hold holds the
person, they are a case's auditor, or a released hold keeps them until its purge): the refusal in the server's words
and, when
the answer says this administrator may disable the account (``held_by_case.may_disable``), a "Disable instead"
button. The button turns the account off as the account's edit does (PATCH /users/{id} with is_active false, that
route's own checks and confirmation of identity, through apiRequest), and the list is read again, the person shown
disabled. Without ``may_disable``, the refusal alone. Any other refusal of a deletion is shown as before.

The page's own functions (deleteUser, offerDisableInstead, and the request helper that reads the answer) are run by
Node; tests/test_a_deletion_an_open_case_holds.py covers the answer the server gives.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP_JS = ROOT / "static" / "js" / "app.js"
REFUSAL = ("cy or a vault cy owns is in compliance case C-2026-0041, which is active: the account cannot be deleted "
           "while the case is open. Nothing was deleted.")


def _function(js, name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", js)
    assert found, name
    start = found.start() + 1
    return js[start:js.index("\n}\n", start) + 3]


def _constant(js, name):
    found = re.search(rf"\nconst {re.escape(name)} = .*?;\n", js, re.S)
    assert found, name
    return found.group(0)


PRELUDE = r"""
const asked = [], confirms = [], toasts = [], counted = [];
let answers = {}, confirming = [], listed = 0, coming = 0;
global.apiRequest = async (path, options) => {
    const method = (options || {}).method || 'GET';
    if (path.startsWith('/calendar/of/')) {      // before a question
        counted.push(path);
        if (coming === null) throw new Error('no answer');
        return { coming_with_others: coming };
    }
    asked.push({ path, method, body: (options || {}).body ? JSON.parse(options.body) : null });
    const answer = answers[method + ' ' + path];
    if (answer instanceof Error) throw answer;
    return answer === undefined ? {} : answer;
};
const showConfirm = async (message, title, input, label) => {
    confirms.push({ message, title, label: label || null });
    return confirming.length ? confirming.shift() : true;
};
const showSuccess = (m) => toasts.push(['success', m]);
const showError = (m) => toasts.push(['error', m]);
const showWarning = (m) => toasts.push(['warning', m]);
const loadUsers = async () => { listed += 1; };
function refused(heldByCase, reason = 'held_by_case', status = 409) {
    const err = new Error(%(refusal)s);
    err.status = status;
    err.reason = reason;
    if (heldByCase !== undefined) err.heldByCase = heldByCase;
    return err;
}
const out = (value) => console.log(JSON.stringify(value));
""".replace("%(refusal)s", json.dumps(REFUSAL))


def _node(scenario, functions=("failedTo", "deleteUser", "offerDisableInstead"), prelude=PRELUDE):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    constants = ("KEYS_LOST_WHEN_DISABLED", "EVENTS_STAY", "EVENTS_CANCELLED")
    script = (prelude + "".join(_constant(js, n) for n in constants)
              + "".join(_function(js, n) for n in ("comingEventsLine", *functions))
              + "(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


SEEN = "out({ asked, confirms, toasts, listed });"
KEYS_LOST = ("It also loses its keys to other people\u2019s zero-knowledge vaults. Enabling the account again does not "
             "bring them back: each vault\u2019s owner has to give access again.")


def test_the_edit_dialog_says_what_does_not_come_back_before_it_disables_an_account():
    """Asked only when the save turns an account off; declined, nothing is sent."""
    js = APP_JS.read_text(encoding="utf-8")
    start = js.index("        editUserForm.addEventListener('submit', async (e) => {")
    handler = js[start:js.index("\n        });\n", start) + len("\n        });\n")]
    got = _node(r"""
const window = {};
const fields = { 'edit-user-id': { value: 'u-cy' }, 'edit-user-email': { value: '' },
                 'edit-user-role': { value: 'user' }, 'edit-user-active': { checked: false } };
const document = { getElementById: (id) => fields[id] };
const usersView = { users: [{ id: 'u-cy', username: 'cy', email: null, role: 'user', is_active: true }] };
const askFirst = () => false, addQuotaChange = () => {}, closeModal = () => {};
let submit;
const editUserForm = { addEventListener: (_what, f) => { submit = f; } };
""" + handler + r"""
const saves = [];
const save = async (is, becomes, yes) => {
    usersView.users[0].is_active = is; fields['edit-user-active'].checked = becomes; confirming = [yes];
    asked.length = 0; confirms.length = 0;
    await submit({ preventDefault() {} });
    saves.push({ asked: confirms.slice(), sent: asked.map((a) => a.body.is_active) });
};
await save(true, false, false);
await save(true, false, true);
await save(true, true, false);
await save(false, true, false);
await save(false, false, false);
out(saves);
""")
    declined, disabled, *others = got
    assert declined["asked"] == disabled["asked"] and (declined["sent"], disabled["sent"]) == ([], [False])
    (question,) = disabled["asked"]
    assert (question["title"], question["label"]) == ("Disable cy?", "Disable")
    assert question["message"].endswith(KEYS_LOST) and "keeps its files" in question["message"]
    assert [(o["asked"], o["sent"]) for o in others] == [([], [True]), ([], [True]), ([], [False])]


def test_the_edit_dialog_says_what_becomes_of_the_events_before_it_makes_an_account_external():
    """Asked only for that change of role, and only where they organise coming events with others or nobody can say;
    declined, nothing is sent. An account that is disabled in the same step is asked about once."""
    js = APP_JS.read_text(encoding="utf-8")
    start = js.index("        editUserForm.addEventListener('submit', async (e) => {")
    handler = js[start:js.index("\n        });\n", start) + len("\n        });\n")]
    got = _node(r"""
const window = {};
const fields = { 'edit-user-id': { value: 'u-cy' }, 'edit-user-email': { value: '' },
                 'edit-user-role': { value: 'user' }, 'edit-user-active': { checked: true } };
const document = { getElementById: (id) => fields[id] };
const usersView = { users: [{ id: 'u-cy', username: 'cy', email: null, role: 'user', is_active: true }] };
const askFirst = () => false, addQuotaChange = () => {}, closeModal = () => {};
let submit;
const editUserForm = { addEventListener: (_what, f) => { submit = f; } };
""" + handler + r"""
const saves = [];
const save = async (was, becomes, count, yes, active = true) => {
    usersView.users[0].role = was; fields['edit-user-role'].value = becomes; confirming = [yes];
    fields['edit-user-active'].checked = active;
    coming = count;
    asked.length = 0; confirms.length = 0;
    await submit({ preventDefault() {} });
    saves.push({ asked: confirms.slice(), sent: asked.filter((a) => a.method === 'PATCH').map((a) => a.body.role) });
};
await save('user', 'external', 2, false);
await save('user', 'external', 1, true);
await save('user', 'external', null, true);
await save('user', 'external', 2, true, false);
await save('user', 'external', 0, false);
await save('external', 'external', 2, false);
await save('external', 'user', 2, false);
out(saves);
""")
    declined, one, unread, disabled, *others = got
    (question,), (single,), (unknown,), (once,) = (g["asked"] for g in (declined, one, unread, disabled))
    assert (question["title"], question["label"]) == ("Make cy external?", "Make external")
    assert question["message"] == (
        "cy then has no calendar here, and nobody else can change or cancel what they organise. What should not take "
        "place is best cancelled by them first. cy organises 2 coming events with others. They stay as planned.")
    assert "cy organises 1 coming event with others. It stays as planned." in single["message"]
    assert "How many coming events with others they organise could not be read." in unknown["message"]
    assert once["title"] == "Disable cy?" and "2 coming events with others. They stay as planned." in once["message"]
    assert [g["sent"] for g in (declined, one, unread, disabled)] == [[], ["external"], ["external"], ["external"]]
    assert [(o["asked"], o["sent"]) for o in others] == [([], ["external"]), ([], ["external"]), ([], ["user"])]


def test_an_administrator_who_may_disable_is_offered_disable_instead_and_it_disables_the_account():
    got = _node(r"""
answers['POST /users/u-cy/delete'] = refused({ may_disable: true, cases: [{ id: 'c1', number: 'C-2026-0041' }] });
await deleteUser('u-cy', 'cy');
""" + SEEN)
    assert [a["path"] for a in got["asked"]] == ["/users/u-cy/delete", "/users/u-cy"]
    assert got["asked"][1] == {"path": "/users/u-cy", "method": "PATCH", "body": {"is_active": False}}
    offer = got["confirms"][2]
    assert offer["label"] == "Disable instead" and offer["title"] == '"cy" cannot be deleted'
    assert offer["message"].startswith(REFUSAL)
    assert "You can disable the account instead: cy can no longer sign in" in offer["message"]
    assert offer["message"].endswith(KEYS_LOST), "what enabling it again does not give back"
    assert got["toasts"] == [["success", "cy is disabled"]]
    assert got["listed"] == 1, "the list is read again, the person shown disabled"


def test_the_offer_declined_disables_nothing():
    got = _node(r"""
answers['POST /users/u-cy/delete'] = refused({ may_disable: true });
confirming = [true, true, false];
await deleteUser('u-cy', 'cy');
""" + SEEN)
    assert [a["method"] for a in got["asked"]] == ["POST"]
    assert got["confirms"][2]["label"] == "Disable instead"
    assert got["toasts"] == [] and got["listed"] == 0


@pytest.mark.parametrize("held", ["{ may_disable: false }", "{}", "undefined", "{ may_disable: 'yes' }"],
                         ids=["may_not_disable", "nothing_said", "no_keys", "not_a_yes"])
def test_without_may_disable_the_refusal_is_shown_and_no_button_is_offered(held):
    """Mutation: the button offered whatever may_disable says: caught."""
    got = _node(f"answers['POST /users/u-cy/delete'] = refused({held});\nawait deleteUser('u-cy', 'cy');\n" + SEEN)
    assert [c["label"] for c in got["confirms"]] == ["Delete", "Delete"], "only the two confirmations of the deletion"
    assert [a["method"] for a in got["asked"]] == ["POST"]
    assert got["toasts"] == [["error", "Failed to delete user: " + REFUSAL]] and got["listed"] == 0


@pytest.mark.parametrize("other", ["refused({ may_disable: true }, 'held_by_case', 403)",
                                   "refused({ may_disable: true }, null)",
                                   "refused(undefined, 'something_else')"],
                         ids=["not_a_409", "no_reason", "another_reason"])
def test_any_other_refusal_of_a_deletion_is_shown_as_before(other):
    got = _node(f"answers['POST /users/u-cy/delete'] = {other};\nawait deleteUser('u-cy', 'cy');\n" + SEEN)
    assert len(got["confirms"]) == 2 and [a["method"] for a in got["asked"]] == ["POST"]
    assert got["toasts"] == [["error", "Failed to delete user: " + REFUSAL]]


def test_a_disable_the_route_refuses_is_said_and_the_list_is_left_alone():
    got = _node(r"""
answers['POST /users/u-cy/delete'] = refused({ may_disable: true });
const no = new Error('Cannot deactivate the last administrator who can act.');
no.status = 400;
answers['PATCH /users/u-cy'] = no;
await deleteUser('u-cy', 'cy');
""" + SEEN)
    assert [a["method"] for a in got["asked"]] == ["POST", "PATCH"]
    said = "Failed to disable user: Cannot deactivate the last administrator who can act."
    assert got["toasts"] == [["error", said]]
    assert got["listed"] == 0


def test_what_becomes_of_the_events_they_organise_is_said_before_a_deletion_and_a_disabling():
    messages, counted = _node(r"""
answers['POST /users/u-cy/delete'] = refused({ may_disable: true });
for (const n of [1, 3, null]) { coming = n; await deleteUser('u-cy', 'cy'); }
out([confirms.map((c) => c.message), counted]);
""")
    assert counted == ["/calendar/of/u-cy"] * 6
    unread = "How many coming events with others they organise could not be read."
    ends = [("cy organises 1 coming event with others. It is cancelled and stays in the others\u2019 calendars, "
             "crossed out.", "cy organises 1 coming event with others. It stays as planned."),
            ("cy organises 3 coming events with others. They are cancelled and stay in the others\u2019 calendars, "
             "crossed out.", "cy organises 3 coming events with others. They stay as planned."), (unread, unread)]
    for (first, _typed, offer), (deleted, disabled) in zip((messages[n:n + 3] for n in (0, 3, 6)), ends):
        assert first == ("What is theirs is deleted too: notes, messages, calendar events nobody else is in and, "
                         "where they have one, their main vault with its files. Files they put in the vaults of others "
                         "stay. This cannot be undone. " + deleted)
        assert offer.endswith(KEYS_LOST + " " + disabled)


def test_a_deletion_that_goes_through_is_unchanged():
    got = _node("await deleteUser('u-cy', 'cy');\n" + SEEN)
    assert [a["method"] for a in got["asked"]] == ["POST"] and len(got["confirms"]) == 2
    assert got["toasts"] == [["success", "User deleted successfully"]] and got["listed"] == 1


# --------------------------------------------------------------------------- the answer as the page reads it

REQUEST = r"""
var authToken = 'token-1', _sessionsEnded = 0;
const LISTS_ASKED_AGAIN = [];
const API_BASE = '/api';
let served = null;
global.fetch = async () => ({
    status: served.status, ok: served.status < 300, statusText: 'Conflict',
    headers: { get: (name) => (name.toLowerCase() === 'content-type' ? 'application/json' : null) },
    text: async () => JSON.stringify(served.body),
});
console.log = () => {};
console.error = () => {};
const errorKind = () => '';
const out = (value) => process.stdout.write(JSON.stringify(value) + '\n');
"""


def test_the_request_helper_hands_the_page_what_the_answer_says_of_the_case():
    """The keys the server sends beside the sentence reach the page as the refusal it branches on."""
    got = _node(r"""
const seen = [];
for (const body of [
    { detail: 'Refused.', reason: 'held_by_case', held_by_case: { may_disable: true } },
    { detail: 'Refused.', reason: 'held_by_case', held_by_case: { may_disable: false } },
    { detail: 'Refused.' },
]) {
    served = { status: 409, body };
    try { await _apiRequestNow('/users/u-cy/delete', { method: 'POST' }); seen.push('answered'); }
    catch (e) { seen.push([e.message, e.status, e.reason === undefined ? null : e.reason,
                           e.heldByCase === undefined ? null : e.heldByCase]); }
}
out(seen);
""", functions=("authHeaders", "_listKept", "_consoleAddress", "vaultHeaderNames", "_apiRequestNow"), prelude=REQUEST)
    assert got == [["Refused.", 409, "held_by_case", {"may_disable": True}],
                   ["Refused.", 409, "held_by_case", {"may_disable": False}],
                   ["Refused.", 409, None, None]]


# --------------------------------------------------------------------------- from the answer to the button

# A case keeps the account of its auditor, and of a custodian a released hold keeps until its purge, beyond an open
# case's hold: the server answers those as it answers an open case's, and the page offers the same button.
KEPT = {
    "auditor": ("bea is the auditor of a compliance case: an auditor's account is kept with the records of its "
                "cases. Nothing was deleted."),
    "released_hold": ("This person is the custodian of a case, whose legal hold kept files, folders or names that "
                      "wait for their purge: the account cannot be deleted until they are purged."),
    "open_case": ("bea or a vault bea owns is in an open compliance case: the account cannot be deleted while the "
                  "case is open. Nothing was deleted."),
}

CHAIN = r"""
var authToken = 'token-1', _sessionsEnded = 0;
const LISTS_ASKED_AGAIN = [];
const API_BASE = '/api';
const asked = [], confirms = [], toasts = [], served = {};
let listed = 0;
global.fetch = async (url, options) => {
    const method = (options || {}).method || 'GET';
    if (!url.startsWith('/api/calendar/of/')) {
        asked.push({ path: url, method, body: (options || {}).body ? JSON.parse(options.body) : null });
    }
    const answer = served[method + ' ' + url] || { status: 200, body: {} };
    return {
        status: answer.status, ok: answer.status < 300, statusText: 'Conflict',
        headers: { get: (name) => (name.toLowerCase() === 'content-type' ? 'application/json' : null) },
        text: async () => JSON.stringify(answer.body),
    };
};
const showConfirm = async (message, title, input, label) => {
    confirms.push({ message, title, label: label || null });
    return true;
};
const showSuccess = (m) => toasts.push(['success', m]);
const showError = (m) => toasts.push(['error', m]);
const showWarning = (m) => toasts.push(['warning', m]);
const loadUsers = async () => { listed += 1; };
console.log = () => {};
console.error = () => {};
const errorKind = () => '';
const out = (value) => process.stdout.write(JSON.stringify(value) + '\n');
"""


def _served(body) -> str:
    """The scenario: the server answers the deletion with ``body`` (409), and the page deletes bea."""
    return (f"served['POST /api/users/u-bea/delete'] = {{ status: 409, body: {json.dumps(body)} }};\n"
            "await deleteUser('u-bea', 'bea');\n" + SEEN)


CHAINED = ("authHeaders", "_listKept", "_consoleAddress", "vaultHeaderNames", "apiRequest",
           "_apiRequestNow", "failedTo", "deleteUser", "offerDisableInstead")


@pytest.mark.parametrize("cases", [True, False], ids=["reader", "concerned"])
@pytest.mark.parametrize("kind", sorted(KEPT))
def test_the_answer_for_an_account_a_case_keeps_offers_disable_instead_and_it_disables_the_account(kind, cases):
    """The server's answer, as it sends it for a case's auditor, a custodian a released hold keeps and a person an
    open case holds, read by the page's own request helper: the same "Disable instead" button."""
    held = {"may_disable": True, **({"cases": [{"id": "c1", "number": "C-2026-0054"}]} if cases else {})}
    body = {"detail": KEPT[kind], "reason": "held_by_case", "held_by_case": held}
    got = _node(_served(body), functions=CHAINED, prelude=CHAIN)
    assert [(a["method"], a["path"]) for a in got["asked"]] == [("POST", "/api/users/u-bea/delete"),
                                                               ("PATCH", "/api/users/u-bea")]
    assert got["asked"][1]["body"] == {"is_active": False}
    offer = got["confirms"][2]
    assert offer["label"] == "Disable instead" and offer["title"] == '"bea" cannot be deleted'
    assert offer["message"].startswith(KEPT[kind] + " You can disable the account instead: bea can no longer sign in")
    assert got["toasts"] == [["success", "bea is disabled"]] and got["listed"] == 1


@pytest.mark.parametrize("kind", sorted(KEPT))
def test_the_answer_for_an_account_a_case_keeps_without_may_disable_shows_the_refusal_alone(kind):
    body = {"detail": KEPT[kind], "reason": "held_by_case", "held_by_case": {"may_disable": False}}
    got = _node(_served(body), functions=CHAINED, prelude=CHAIN)
    assert [a["method"] for a in got["asked"]] == ["POST"] and len(got["confirms"]) == 2
    assert got["toasts"] == [["error", "Failed to delete user: " + KEPT[kind]]] and got["listed"] == 0


# --------------------------------------------------------------------------- an answer that cannot say what was done

UNSURE = ("The vault lost its database while it was saving this, and cannot tell whether it was saved. "
          "Look before you try again.")


def test_the_request_helper_takes_an_answer_that_cannot_say_for_no_answer_and_keeps_its_sentence():
    """The vault lost its database while it saved (503, reason database-unsure): what was asked may be done, so the
    error says that no answer of what became of it came (unanswered), and the vault's sentence is still the one to say.
    A busy answer says that nothing was done, as before. (mutations: leave the error as a refusal, or let serverWords
    drop the sentence of an error without an answer -> red.)"""
    got = _node(r"""
const seen = [];
for (const body of [{ detail: UNSURE, reason: 'database-unsure' }, { detail: 'busy', reason: 'busy' }]) {
    served = { status: 503, body };
    try { await _apiRequestNow('/users/u-cy/delete', { method: 'POST' }); seen.push('answered'); }
    catch (e) { seen.push([e.message, e.status, !!e.unanswered, !!e.unsure, serverWords(e)]); }
}
out(seen);
""".replace("UNSURE", json.dumps(UNSURE)),
                functions=("authHeaders", "_listKept", "_consoleAddress", "vaultHeaderNames", "_apiRequestNow",
                           "serverWords"), prelude=REQUEST)
    assert got == [[UNSURE, 503, True, True, UNSURE], ["busy", 503, False, False, "busy"]], got


def test_a_deletion_the_vault_cannot_say_it_did_is_told_in_its_sentence_alone():
    """Not "Failed to delete user": it may be deleted. The list is not read again, nor is anything sent again.
    (mutation: put "Failed to ..." before every sentence -> red.)"""
    body = {"detail": UNSURE, "reason": "database-unsure"}
    got = _node(f"served['POST /api/users/u-bea/delete'] = {{ status: 503, body: {json.dumps(body)} }};\n"
                "await deleteUser('u-bea', 'bea');\n" + SEEN, functions=CHAINED, prelude=CHAIN)
    assert [a["method"] for a in got["asked"]] == ["POST"], got
    assert got["toasts"] == [["error", UNSURE]] and got["listed"] == 0, got
