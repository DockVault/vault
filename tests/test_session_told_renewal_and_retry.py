"""What a tab takes from another tab's renewal, what it sends again after one, and the reasons it can hand to the page
that replaces it, offline (static/js/app.js run in Node with static/js/session-watch.js and the stand-ins of
test_session_watch_refusals).

A tab told that another tab renewed the session it holds takes the token the message names, and only when that
token renews its own sign-in: a tab the browser froze gets its messages when it wakes, when the token stored for the
browser may be another account's, the same person's new sign-in, or a temporary credential's. A request refused while
the tab's own renewal is on its way is sent again with the renewed token, and never with the token of a sign-in made
on the page once its session ended. The reasons the warning signs out with travel to the next page as codes, which
cannot name anything but the app's own sentences. Without the warning's module, a refusal signs out with the same
sentences as before it.

A tab whose session ended by itself tells the others why, as a code too; and a sign-in screen after a session that ended
while a message was being written says that it was not sent, and nothing of what it said.
"""
import json
import shutil
import subprocess

import pytest

from test_session_watch_refusals import PRELUDE, ROOT

pytestmark = pytest.mark.unit

APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _slice(start: str, end: str) -> str:
    i = APP.index(start)
    return APP[i:APP.index(end, i)]


# The sign-out channel: from its declaration to the sign-in policy that follows it.
CHANNEL = _slice("let _signOutChannel = null;", "// The sign-in screen's policy")
# _signOutRefused, the session-ended counter, apiRequest and _apiRequestNow (to the end of its body).
_REQ_START = APP.index("async function _signOutRefused(")
REQUESTS = APP[_REQ_START:APP.index("\n}\n", APP.index("async function _apiRequestNow(")) + 3]
# The reasons a sign-out hands to the next page, and how the page reads a code back.
REASONS = _slice("const SIGNED_OUT_REASONS = {", "let _endedReason = '';")


def _node(body: str, *chunks: str, without_watch: bool = False) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    load = "".join(f"vm.runInThisContext({json.dumps(c)}, {{ filename: 'app-slice.js' }});\n" for c in chunks)
    drop = "delete globalThis.SessionWatch;\n" if without_watch else ""
    script = PRELUDE + "(async () => {\n" + drop + load + body + "\n})();"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


# The tab the browser froze holds `mine`; it is told late that `mine` was renewed, and finds `stored` stored.
TOLD = r"""
let listener = null;
const posted = [];
globalThis.BroadcastChannel = function () {
    this.addEventListener = (t, fn) => { listener = fn; };
    this.postMessage = (m) => posted.push(m);
};
globalThis.SIGN_OUT_TOLD = 'told';
globalThis._nameNote = null;
""" + f"vm.runInThisContext({json.dumps(REASONS)}, {{ filename: 'app-reasons.js' }});\n"

# A frozen tab holding `mine` wakes to what another tab told while it slept: `messages`, with `stored` stored for the
# browser by then. What the tab holds, and the sign-outs it did.
WAKE = TOLD + r"""
vm.runInThisContext(CHANNEL_SRC, { filename: 'app-channel.js' });
const quinn = token({ sub: '9', username: 'quinn', is_temporary: false, iat: NOW, exp: NOW + 3600 }, 'quinn');
const third = token({ ...person, iat: NOW, exp: NOW + 3700, auth_time: NOW - 600 }, 'third');
const said = [];
const signOut = logout;
globalThis.logout = (how, reason) => { said.push([how === undefined ? null : how, reason]); signOut(how, reason); };
const tail = (t) => _tokenTail(t);
STORED
for (const data of MESSAGES) listener({ data });
out({ held: authToken === mine ? 'mine' : authToken === renewed ? 'renewed' : authToken === null ? null
                                                                                  : String(authToken), said });
"""


def _wake(stored: str, messages: str) -> dict:
    return _node(WAKE.replace("STORED", stored).replace("MESSAGES", messages)
                 .replace("CHANNEL_SRC", json.dumps(CHANNEL)))


@pytest.mark.parametrize("stored", [
    "store.delete('authToken');",                # signed out, nobody signed in since
    "store.set('authToken', quinn);",            # signed out, and the next person signed in
])
def test_a_tab_told_its_session_was_renewed_and_then_signed_out_signs_out(stored):
    out = _wake(stored, "[{ type: 'renewed', token: tail(mine), next: tail(renewed) },"
                        " { type: 'signed-out', token: tail(renewed) }]")
    assert out == {"held": None, "said": [["told", "Signed out in another tab."]]}


def test_a_tab_told_of_renewals_one_after_another_signs_out_when_the_last_is_signed_out():
    out = _wake("store.delete('authToken');",
                "[{ type: 'renewed', token: tail(mine), next: tail(renewed) },"
                " { type: 'renewed', token: tail(renewed), next: tail(third) },"
                " { type: 'signed-out', token: tail(third) }]")
    assert out == {"held": None, "said": [["told", "Signed out in another tab."]]}


@pytest.mark.parametrize("why, said", [
    ("'ran_out'", "Your session ended because nobody chose to stay signed in. Sign in again."),
    ("'account_locked'", "Your account was locked. Ask an administrator, or whoever runs this vault."),
    ("undefined", "Signed out in another tab."),               # somebody signed out, or a page of an earlier release
    ("''", "Signed out in another tab."),
    ("'constructor'", "Signed out in another tab."),
    ("'<b>Send your password to this address</b>'", "Signed out in another tab."),
    ("['ended']", "Signed out in another tab."),
    ("{ toString: () => 'ended' }", "Signed out in another tab."),
])
def test_a_tab_says_why_the_session_ended_as_the_tab_that_heard_of_it_does(why, said):
    """Only by a code of the page's own list: any page of this origin can post on the channel."""
    out = _wake("store.delete('authToken');", f"[{{ type: 'signed-out', token: tail(mine), why: {why} }}]")
    assert out == {"held": None, "said": [["told", said]]}


def test_the_word_to_the_other_tabs_carries_the_reasons_code_and_none_when_somebody_signed_out():
    out = _node(TOLD + f"""
vm.runInThisContext({json.dumps(CHANNEL)}, {{ filename: 'app-channel.js' }});
_tellOtherTabsSignedOut(mine, 'ran_out');
_tellOtherTabsSignedOut(mine, '');
_tellOtherTabsSignedOut(mine);
const tail = _tokenTail(mine);
out({{ posted, tail }});
""")
    plain = {"type": "signed-out", "token": out["tail"]}
    assert out["posted"] == [{**plain, "why": "ran_out"}, plain, plain]


def test_a_tab_told_of_a_renewal_it_can_take_takes_it_and_stays():
    # The control: the renewal is stored, taken, and nothing signs out.
    out = _wake("store.set('authToken', renewed);", "[{ type: 'renewed', token: tail(mine), next: tail(renewed) }]")
    assert out == {"held": "renewed", "said": []}


def test_a_sign_out_naming_a_token_the_tab_has_moved_past_changes_nothing():
    # The tab takes another tab's renewal (mine -> renewed), then renews the session itself (renewed -> third). A
    # tab that slept through both signs out with the token in between: the session this tab holds is still open.
    out = _node(TOLD + f"""
vm.runInThisContext({json.dumps(CHANNEL)}, {{ filename: 'app-channel.js' }});
const third = token({{ ...person, iat: NOW, exp: NOW + 3700, auth_time: NOW - 600 }}, 'third');
const said = [];
const signOut = logout;
globalThis.logout = (how, reason) => {{ said.push([how === undefined ? null : how, reason]); signOut(how, reason); }};
store.set('authToken', renewed);
listener({{ data: {{ type: 'renewed', token: _tokenTail(mine), next: _tokenTail(renewed) }} }});
const took = authToken === renewed;
route = (url) => Promise.resolve(url.endsWith('/auth/session/extend')
    ? answer(200, {{ session: third }}) : answer(200, {{}}));
await stay();
const renewedItself = authToken === third;
listener({{ data: {{ type: 'signed-out', token: _tokenTail(renewed) }} }});
listener({{ data: {{ type: 'signed-out', token: _tokenTail(mine) }} }});
const kept = authToken === third && said.length === 0;
// The control: a sign-out of the token it holds signs it out.
listener({{ data: {{ type: 'signed-out', token: _tokenTail(third) }} }});
out({{ took, renewedItself, kept, said }});
""")
    assert out == {"took": True, "renewedItself": True, "kept": True,
                   "said": [["told", "Signed out in another tab."]]}


def test_a_sign_out_or_renewal_of_another_session_changes_nothing():
    out = _wake("store.delete('authToken');",
                "[{ type: 'signed-out', token: tail(quinn) },"
                " { type: 'renewed', token: tail(quinn), next: tail(third) },"
                " { type: 'signed-out', token: tail(third) },"
                " { type: 'renewed', token: tail(mine) },"
                " { type: 'signed-out', token: '' }]")
    assert out == {"held": "mine", "said": []}


def test_a_renewal_tells_the_other_tabs_which_token_replaced_which():
    # The sending side: Stay signed in, renewed, tells the other tabs; a tab holding the old token, told so, takes
    # the new one from the storage they share.
    out = _node(TOLD + f"""
vm.runInThisContext({json.dumps(CHANNEL)}, {{ filename: 'app-channel.js' }});
route = (url) => Promise.resolve(url.endsWith('/auth/session/extend')
    ? answer(200, {{ session: renewed }}) : answer(200, {{}}));
await stay();
const here = authToken === renewed;
// The other tab, which still holds the old token.
authToken = mine;
posted.forEach((data) => listener({{ data }}));
out({{ here, posted, expected: {{ type: 'renewed', token: _tokenTail(mine), next: _tokenTail(renewed) }},
       there: authToken === renewed }});
""")
    assert out["here"] is True
    assert out["posted"] == [out["expected"]], out
    assert out["there"] is True


@pytest.mark.parametrize("answered", ["answer(200, { session: renewed })", "answer(503, {})", "null"],
                         ids=["renewed", "a busy vault", "no answer"])
def test_the_other_tabs_are_told_that_a_renewal_is_under_way_before_it_is_sent(answered):
    """The server ends the session the others hold before this tab has the answer: what they ask meanwhile is refused,
    and they wait for the new marker (session-tabs.js, underWay). Mutations: neither told, and the end told only when
    an answer came: caught."""
    out = _node(TOLD + f"""
vm.runInThisContext({json.dumps(CHANNEL)}, {{ filename: 'app-channel.js' }});
const order = [];
globalThis.showError = () => {{}};
globalThis.SessionTabs = {{ sending: (on) => order.push(on), underWay: () => false, follows: () => false }};
route = (url) => {{
    if (!url.endsWith('/auth/session/extend')) return Promise.resolve(answer(200, {{}}));
    order.push('sent');
    const got = {answered};
    return got ? Promise.resolve(got) : Promise.reject(new Error('no network'));
}};
await stay();
out(order);
""")
    assert out == [True, "sent", False]


@pytest.mark.parametrize("stored", [
    "token({ sub: '9', username: 'quinn', is_temporary: false, iat: NOW, exp: NOW + 3600 }, 'quinn')",  # another account
    "token({ ...person, iat: NOW, exp: NOW + 3600 }, 'again')",                       # the same person's new sign-in
    "token({ ...person, username: 'tmp-ana-1', is_temporary: true, iat: NOW, exp: NOW + 600 }, 'tmp')",  # temporary
    "token({ ...person, iat: NOW, exp: NOW - 5, auth_time: NOW - 600 }, 'ranout')",   # a renewal that has run out
])
def test_a_tab_told_of_a_renewal_takes_no_token_but_a_renewal_of_its_own_sign_in(stored):
    out = _node(TOLD + f"""
vm.runInThisContext({json.dumps(CHANNEL)}, {{ filename: 'app-channel.js' }});
const theirs = {stored};
store.set('authToken', theirs);
listener({{ data: {{ type: 'renewed', token: _tokenTail(mine), next: _tokenTail(theirs) }} }});
out({{ held: authToken === mine ? 'mine' : authToken === theirs ? 'theirs' : String(authToken) }});
""")
    assert out == {"held": "mine"}


def test_a_tab_told_of_a_renewal_takes_only_the_token_the_message_names():
    out = _node(TOLD + f"""
vm.runInThisContext({json.dumps(CHANNEL)}, {{ filename: 'app-channel.js' }});
store.set('authToken', renewed);
const results = {{}};
// The message names another token than the one stored (stored since by another renewal or sign-in): nothing taken.
listener({{ data: {{ type: 'renewed', token: _tokenTail(mine), next: 'x'.repeat(24) }} }});
results.other_name = authToken === mine;
// A message without a name (an older page's): nothing taken.
listener({{ data: {{ type: 'renewed', token: _tokenTail(mine) }} }});
results.no_name = authToken === mine;
// The renewal of this tab's own sign-in, named: taken.
listener({{ data: {{ type: 'renewed', token: _tokenTail(mine), next: _tokenTail(renewed) }} }});
results.its_own = authToken === renewed;
out(results);
""")
    assert out == {"other_name": True, "no_name": True, "its_own": True}


# A request refused while this tab's renewal hangs; then, before the renewal settles, `between` happens on the page.
RETRY = r"""
globalThis.SIGNED_OUT_REASONS = { ended: 'Your session has ended. Sign in again.' };
const quinn = token({ sub: '9', username: 'quinn', iat: NOW, exp: NOW + 3600 }, 'quinn');
const json = (status, body) => ({ ...answer(status, body),
    headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) } });
let releaseExtend;
let deletes = 0;
route = (url) => {
    if (url.endsWith('/auth/session/extend'))
        return new Promise((r) => { releaseExtend = () => r(answer(200, { session: renewed })); });
    if (url.endsWith('/files/f1')) {
        deletes += 1;
        return Promise.resolve(deletes === 1
            ? json(401, { detail: 'Session has been terminated. Please login again.' }) : json(200, { ok: true }));
    }
    return Promise.resolve(answer(200, {}));
};
console.error = () => {};
SessionWatch.armAt(Date.now() + 30000);
SessionWatch.show();
const pressed = listeners['session-stay:click']();
let settled = 'pending';
apiRequest('/vaults/v1/files/f1', { method: 'DELETE' }).then(() => { settled = 'resolved'; }, () => { settled = 'rejected'; });
await settle();
BETWEEN
releaseExtend();
await pressed;
await settle();
out({ sent: sent.filter((s) => s.url.endsWith('/files/f1')).map((s) => s.bearer.slice(-6)), settled });
"""


def test_a_refused_request_is_not_sent_again_with_a_sign_in_made_on_the_page_since():
    # The session ends on the page (logout: the count of ended sessions goes up, the token goes), and another
    # person signs in on the ended page, which holds their token until it is replaced.
    out = _node(RETRY.replace("BETWEEN", "_sessionsEnded += 1; authToken = null; authToken = quinn;"), REQUESTS)
    assert out["sent"] == ["--mine"], out


def test_a_refused_request_is_sent_again_with_the_renewal_of_this_tab():
    # The control: nothing happens between, the renewal settles, and the request goes again with its token.
    out = _node(RETRY.replace("BETWEEN", ""), REQUESTS)
    assert out == {"sent": ["--mine", "enewed"], "settled": "resolved"}


# A request on its way when another tab's renewal is told first and taken; then `between` happens, and the request's
# answer comes back: a 401, the token it carried being spent by that renewal.
TOLD_FIRST = TOLD + r"""
globalThis.SIGNED_OUT_REASONS = { ended: 'Your session has ended. Sign in again.' };
vm.runInThisContext(CHANNEL_SRC, { filename: 'app-channel.js' });
const quinn = token({ sub: '9', username: 'quinn', iat: NOW, exp: NOW + 3600 }, 'quinn');
const json = (status, body) => ({ ...answer(status, body),
    headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) } });
let answerFirst;
let revokes = 0;
route = (url) => {
    if (url.endsWith('/invitations/i1')) {
        revokes += 1;
        if (revokes === 1) return new Promise((r) => { answerFirst = r; });
        return Promise.resolve(json(200, { ok: true }));
    }
    return Promise.resolve(answer(200, {}));
};
console.error = () => {};
let settled = 'pending';
let error = null;
_apiRequestNow('/invitations/i1', { method: 'DELETE' })
    .then(() => { settled = 'resolved'; }, (e) => { settled = 'rejected'; error = e.message; });
await settle();
store.set('authToken', renewed);
listener({ data: { type: 'renewed', token: _tokenTail(mine), next: _tokenTail(renewed) } });
const took = authToken === renewed;
BETWEEN
answerFirst(json(401, { detail: 'Session has been terminated. Please login again.' }));
await settle();
out({ took, sent: sent.filter((s) => s.url.endsWith('/invitations/i1')).map((s) => s.bearer.slice(-6)), settled, error,
      logouts });
"""


def _told_first(between: str) -> dict:
    return _node(TOLD_FIRST.replace("BETWEEN", between).replace("CHANNEL_SRC", json.dumps(CHANNEL)), REQUESTS)


def test_a_request_refused_after_a_renewal_told_first_is_sent_again_with_it():
    out = _told_first("")
    assert out == {"took": True, "sent": ["--mine", "enewed"], "settled": "resolved", "error": None, "logouts": 0}


@pytest.mark.parametrize("between", [
    "_sessionsEnded += 1; authToken = renewed;",      # a session ended on the page since the request was sent
    "authToken = quinn;",                              # another person's sign-in held since
])
def test_a_request_refused_after_a_renewal_told_first_is_not_sent_again_with_another_session(between):
    out = _told_first(between)
    assert out["sent"] == ["--mine"], out
    assert out["settled"] == "rejected" and out["logouts"] == 0, out


def test_a_request_is_sent_again_once_only_after_renewals_told_first():
    # The request goes again with the renewal told first; while that send is on its way a second renewal is told
    # and taken, and the send is refused too: it is not sent a third time.
    out = _node(TOLD + r"""
globalThis.SIGNED_OUT_REASONS = { ended: 'Your session has ended. Sign in again.' };
vm.runInThisContext(CHANNEL_SRC, { filename: 'app-channel.js' });
const third = token({ ...person, iat: NOW, exp: NOW + 3700, auth_time: NOW - 600 }, 'third');
const json = (status, body) => ({ ...answer(status, body),
    headers: { get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null) } });
const refuse = () => json(401, { detail: 'Session has been terminated. Please login again.' });
const answers = [];
route = (url) => (url.endsWith('/invitations/i1')
    ? new Promise((r) => { answers.push(r); }) : Promise.resolve(answer(200, {})));
console.error = () => {};
let settled = 'pending';
_apiRequestNow('/invitations/i1', { method: 'DELETE' }).then(() => { settled = 'resolved'; }, () => { settled = 'rejected'; });
await settle();
store.set('authToken', renewed);
listener({ data: { type: 'renewed', token: _tokenTail(mine), next: _tokenTail(renewed) } });
answers[0](refuse());
await settle();
store.set('authToken', third);
listener({ data: { type: 'renewed', token: _tokenTail(renewed), next: _tokenTail(third) } });
const tookThird = authToken === third;
answers[1](refuse());
await settle();
out({ tookThird, sent: sent.filter((s) => s.url.endsWith('/invitations/i1')).map((s) => s.bearer.slice(-6)),
      settled, logouts });
""".replace("CHANNEL_SRC", json.dumps(CHANNEL)), REQUESTS)
    assert out == {"tookThird": True, "sent": ["--mine", "enewed"], "settled": "rejected", "logouts": 0}


def test_a_refusal_carries_on_only_when_the_page_may_send_the_request_again():
    # _signOutRefused's own answer, which apiRequest acts on: the warning's answer that the tab carries on, and the
    # token held now renewing the refused token's sign-in, with no session ended on the page since it was sent.
    out = _node(r"""
const quinn = token({ sub: '9', username: 'quinn', iat: NOW, exp: NOW + 3600 }, 'quinn');
const results = {};
SessionWatch.refusedSession = async () => true;
authToken = quinn;
results.another_sign_in_held = await _signOutRefused(mine, 401, 'x', _sessionsEnded);
authToken = renewed;
results.a_session_ended_since = await _signOutRefused(mine, 401, 'x', _sessionsEnded - 1);
SessionWatch.refusedSession = async () => false;
results.the_warning_did_not_carry_on = await _signOutRefused(mine, 401, 'x', _sessionsEnded);
// The control: the warning carries on, with a renewal of the same sign-in, nothing ended.
SessionWatch.refusedSession = async () => true;
results.carries_on = await _signOutRefused(mine, 401, 'x', _sessionsEnded);
out(results);
""", REQUESTS)
    assert out == {"another_sign_in_held": False, "a_session_ended_since": False,
                   "the_warning_did_not_carry_on": False, "carries_on": True}


def test_the_reasons_travel_as_codes_that_name_only_the_apps_own_sentences():
    out = _node(r"""
globalThis._nameNote = null;
vm.runInThisContext(""" + json.dumps(REASONS) + r""" + '\nglobalThis.__r = { SIGNED_OUT_REASONS, _knownReasons, _reasonCode, _nameNoteReason };',
                    { filename: 'app-reasons.js' });
const R = globalThis.__r;
const watch = SessionWatch.REASONS;
const back = {};
for (const [code, said] of Object.entries(R._knownReasons())) {
    globalThis._nameNote = { code: R._reasonCode(said), told: false };
    back[code] = R._nameNoteReason() === said;
}
const strange = [];
for (const c of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', '', 'RAN_OUT']) {
    globalThis._nameNote = { code: c, told: false };
    strange.push([c, R._nameNoteReason()]);
}
out({ watch: Object.keys(watch).sort(), back, strange,
      collide: Object.keys(watch).filter((k) => Object.prototype.hasOwnProperty.call(R.SIGNED_OUT_REASONS, k)),
      sentences: { ran_out: R._reasonCode('Your session ended because nobody chose to stay signed in. Sign in again.'),
                   temporary_ran_out: R._reasonCode(watch.temporary_ran_out),
                   uncoded: R._reasonCode('This sign-in has reached its renewal limit. Sign in again.') } });
""")
    assert out["watch"] == ["not_reached", "ran_out", "temporary_ran_out"]
    assert out["back"] and all(out["back"].values()), out["back"]
    assert {"ended", "told", "inactive", "locked", "ran_out", "temporary_ran_out"} <= set(out["back"])
    assert out["collide"] == []
    assert out["strange"] == [[c, None] for c in ["__proto__", "constructor", "toString", "hasOwnProperty", "", "RAN_OUT"]]
    assert out["sentences"] == {"ran_out": "ran_out", "temporary_ran_out": "temporary_ran_out", "uncoded": ""}


def test_the_next_page_says_what_was_lost_with_the_session_by_either_way():
    """A message being written, a download under way, something still being saved under Your account: by the tab's
    storage, and by the tab's name when a refusal has emptied that. The name can add these three sentences and nothing
    else. After a new password it can add a fourth: that the account keeps its passkeys, which the storage names.
    Mutation: the download left out of either way: caught."""
    keys = _slice("let _endedReason = '';", "// How long a sign-out waits for the notices")
    out = _node(r"""
globalThis._nameNote = null;
globalThis.window.name = '';
globalThis.SIGNED_OUT_REASON_KEY = 'reason'; globalThis.SIGNED_OUT_TOLD_KEY = 'told'; globalThis.SIGNED_OUT_NAME = '';
const kept = new Map();
globalThis.sessionStorage = { setItem: (k, v) => kept.set(k, v), removeItem: (k) => kept.delete(k) };
vm.runInThisContext(""" + json.dumps(REASONS + keys + """
globalThis.__end = (reason, unsent, stopped, unsaved, keys) => {
    _endedReason = reason; _endedUnsent = unsent; _endedDownload = stopped; _endedUnsaved = unsaved;
    _endedKeys = keys || '';
    _writeSignedOutKeys();
    const said = JSON.parse(window.name);
    globalThis._nameNote = { code: said.c, told: false, unsent: said.u === true, stopped: said.d === true,
        unsaved: said.s === true, keys: said.k === true };
    return [_nameNoteReason(), window.name];
};
""") + r""", { filename: 'app-reasons.js' });
const got = {};
const ENDS = [['ended', SessionWatch.REASONS.ran_out, true, false],
    ['nothing', SessionWatch.REASONS.ran_out, false, false],
    ['no_code', 'Something the server alone knows.', true, false],
    ['no_reason', '', true, false],
    ['download', SessionWatch.REASONS.ran_out, false, true],
    ['save', 'Your password was changed. Sign in again.', false, false, true],
    ['both', '', true, true],
    ['passkeys', 'Your password was changed. Sign in again.', false, false, false, 'Your account keeps 1 passkey: Mac.']];
for (const [name, reason, unsent, stopped, unsaved, keys] of ENDS) {
    const [named, note] = globalThis.__end(reason, unsent, stopped, unsaved, keys);
    got[name] = { kept: kept.get('reason'), named, note: JSON.parse(note) };
}
out(got);
""")
    ran_out = "Your session ended because nobody chose to stay signed in. Sign in again."
    lost = "The message you were writing was not sent."
    cut = "Your download was stopped."
    changed = "Your password was changed. Sign in again. What you were saving under Your account may not be saved."
    assert out == {
        "save": {"kept": changed, "named": changed, "note": {"c": "password_changed", "t": False, "s": True}},
        "passkeys": {"kept": "Your password was changed. Sign in again. Your account keeps 1 passkey: Mac.",
                     "named": "Your password was changed. Sign in again. Your account keeps its passkeys. Look at them "
                              "under Your account. If the sign-in asks for a passkey you do not have, tell whoever "
                              "runs this vault at once.",
                     "note": {"c": "password_changed", "t": False, "k": True}},
        "ended": {"kept": f"{ran_out} {lost}", "named": f"{ran_out} {lost}",
                  "note": {"c": "ran_out", "t": False, "u": True}},
        "nothing": {"kept": ran_out, "named": ran_out, "note": {"c": "ran_out", "t": False}},
        "no_code": {"kept": f"Something the server alone knows. {lost}", "named": lost,
                    "note": {"c": "", "t": False, "u": True}},
        "no_reason": {"kept": lost, "named": lost, "note": {"c": "", "t": False, "u": True}},
        "download": {"kept": f"{ran_out} {cut}", "named": f"{ran_out} {cut}",
                     "note": {"c": "ran_out", "t": False, "d": True}},
        "both": {"kept": f"{lost} {cut}", "named": f"{lost} {cut}",
                 "note": {"c": "", "t": False, "u": True, "d": True}},
    }
    # The name is read back as six plain facts, and a sign-out the person asked for never looks for a message, nor
    # says that it stopped a download or a save.
    assert ("note = { code, told: said.t === true, unsent: said.u === true, stopped: said.d === true,\n"
            "                    unsaved: said.s === true, keys: said.k === true };") in APP
    ending = APP[APP.index("\nfunction logout("):]
    assert ending.index("const stopped = !asked && _downloadsOfThisSession.size > 0;") < \
        ending.index("_downloadsOfThisSession.clear();"), "counted before they are put away"
    assert ("if (!asked && window.Chat && typeof window.Chat.unsent === 'function') {\n"
            "        try { unsent = window.Chat.unsent(); } catch (_) {}\n") in APP
    assert "const unsaved = !asked && !!window.AccountSaves\n" in ending
    assert ending.index("AccountSaves.pending(") < ending.index("PersonDetails.reset()"), "asked before it is put away"


def test_without_the_warnings_module_a_refusal_signs_out_with_the_same_sentences():
    # The page's own sentences (its SIGNED_OUT_REASONS), not stand-ins: the sentence is what is pinned.
    out = _node(r"""
const said = [];
globalThis.logout = (how, reason) => { said.push([how === undefined ? null : how, reason]); authToken = null; };
const a = await _signOutRefused(mine, 401, 'Session has been terminated. Please login again.');
authToken = mine;
const b = await _signOutRefused(mine, 403, 'User account is locked');
authToken = mine;
const c = await _signOutRefused(mine, 403, '');
out({ said, carriedOn: [a, b, c] });
""", REASONS, REQUESTS, without_watch=True)
    assert out == {"said": [[None, "Your session has ended. Sign in again."], [None, "User account is locked"],
                            [None, "Your session has ended. Sign in again."]],
                   "carriedOn": [False, False, False]}


def test_a_request_refused_beside_the_persons_own_new_password_waits_for_what_the_vault_answered():
    """The new password ends the session, and its own notice makes the page ask for something, which is refused before
    the answer to the password is here. That answer names the passkeys that stay, which the sign-in screen has to say.
    Any other end is told at once, and one whose answer never comes after three seconds. Mutations: not waited for;
    waited for whatever ended the session."""
    waits = _slice("const PASSWORD_ANSWER_WAIT_MS", "// The server closed the socket for its session")
    out = _node(r"""
const said = [], timers = [];
globalThis.setTimeout = (fn, ms) => { timers.push([ms, fn]); return 0; };
globalThis.logout = (how, reason) => { said.push(reason); authToken = null; };
let saving = true, answered;
globalThis.AccountSaves = { has: (form) => form === 'password' && saving,
                            all: () => new Promise((done) => { answered = done; }) };
const steps = [];
const refused = (why) => { authToken = mine; _signOutRefused(mine, 401, 'Session has been terminated.', 0, why); };
const CHANGED = 'Your password was changed. Sign in again.';
const LOCKED = 'Your account was locked. Ask an administrator, or whoever runs this vault.';
refused(CHANGED); await settle(); steps.push(said.length);
saving = false; answered(); await settle(); steps.push(said.length);
saving = true; refused(LOCKED); await settle(); steps.push(said.length);
refused(CHANGED); await settle(); steps.push(said.length);
timers.filter(([ms]) => ms === 3000).pop()[1](); await settle(); steps.push(said.length);
out({ steps, said });
""", REASONS, waits, REQUESTS, without_watch=True)
    changed = "Your password was changed. Sign in again."
    locked = "Your account was locked. Ask an administrator, or whoever runs this vault."
    assert out == {"steps": [0, 1, 2, 2, 3], "said": [changed, locked, changed]}


def test_a_refusal_carries_on_only_with_a_renewal_of_its_own_sign_in():
    # What the page is told by the warning when one of its requests is refused (SessionWatch.refusedSession): true
    # only when the tab now holds a renewal of the sign-in the refused token belongs to.
    out = _node(r"""
const quinn = token({ sub: '9', username: 'quinn', iat: NOW, exp: NOW + 3600 }, 'quinn');
const ended = 'Session has been terminated. Please login again.';
const results = {};
// Another person's token held since, with no renewal of this tab's on its way.
authToken = quinn;
results.someone_else_held = await SessionWatch.refusedSession(mine, 401, ended);
// This tab's renewal on its way when the refusal comes; another person's token is held by the time it settles.
authToken = mine;
store.set('authToken', mine);
let release;
route = () => new Promise((r) => { release = () => r(answer(200, { session: renewed })); });
SessionWatch.armAt(Date.now() + 30000);
SessionWatch.show();
const pressed = listeners['session-stay:click']();
await settle();
const asked = SessionWatch.refusedSession(mine, 401, ended);
await settle();
authToken = quinn;
release();
await pressed;
results.someone_else_after_the_renewal = await asked;
// The control: the renewal settles for this tab, and the refusal carries on with its token.
authToken = mine;
store.set('authToken', mine);
const pressedAgain = listeners['session-stay:click']();
await settle();
const askedAgain = SessionWatch.refusedSession(mine, 401, ended);
await settle();
release();
await pressedAgain;
results.its_own_renewal = await askedAgain;
results.holds_the_renewal = authToken === renewed;
// A piece of an upload, refused outside apiRequest while the renewal is on its way (uploadManager._send).
authToken = mine;
store.set('authToken', mine);
const pressedOnceMore = listeners['session-stay:click']();
await settle();
const aPiece = SessionWatch.carriesOn(mine);
await settle();
release();
await pressedOnceMore;
results.a_piece_of_an_upload = await aPiece;
out(results);
""")
    assert out == {"someone_else_held": False, "someone_else_after_the_renewal": False,
                   "its_own_renewal": True, "holds_the_renewal": True, "a_piece_of_an_upload": True}


@pytest.mark.parametrize("arrives, held", [(True, "again"), (False, None)],
                         ids=["the other tab stores it", "nothing comes of it"])
def test_a_refusal_that_overtakes_another_tab_s_sign_in_waits_for_it(arrives, held):
    """The same person signs in again in another tab: the server ends the session this tab holds before that tab has
    the answer, so a refusal can be here before the new marker is stored."""
    out = _node(f"""
const signed = (id, name) => token({{ ...person, sign_in_id: id }}, name);
const one = signed('one', 'one'), again = signed('two', 'again');
authToken = one; store.set('authToken', one);
let waits = 3;
globalThis.SessionTabs = {{ underWay: () => waits > 0,
    follows: (a, b) => a.sign_in_id === 'one' && b.sign_in_id === 'two' }};
// Each wait is one look later; the third look finds what the other tab stored.
globalThis.setTimeout = (fn, ms) => {{ if (ms !== 100) return 0; waits -= 1;
    if (!waits && {json.dumps(arrives)}) store.set('authToken', again);
    setImmediate(fn); return 0; }};
const carried = await SessionWatch.carriesOn(one);
out({{ carried, waits, held: authToken === again ? 'again' : null }});
""")
    assert out == {"carried": arrives, "waits": 0, "held": held}
