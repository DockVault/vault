"""The lists of vaults and chats are asked for at the sign-in, by many pages and at each return to the tab, and mostly
nothing in them has changed: the page keeps the last answer in its memory and asks only whether there is anything new.
"""
import json
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_core import _befriend, _db, _group, _list, _me, _say, room  # noqa: E402,F401
from test_chat_privacy import told  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401
from test_session_told_renewal_and_retry import CHANNEL, REQUESTS, TOLD, _node  # noqa: E402

from app.api import chat_router as routes  # noqa: E402

pytestmark = pytest.mark.unit


# ------------------------------------------------------------------------------------------------- the server

def _asked(w, who, tag=None):
    with _db(w) as db:
        return routes.list_conversations(
            current_user=_me(db, who), db=db, request=SimpleNamespace(headers={"If-None-Match": tag} if tag else {}))


def test_the_list_of_chats_is_not_sent_again_until_something_in_it_is_new(told):                        # noqa: F811
    w = told
    _befriend(w, w.ada, w.bob)
    group = _group(w, w.ada, "Plans", [w.bob])
    first = _asked(w, w.bob)
    tag = first.headers["ETag"]
    assert first.status_code == 200 and json.loads(first.body)["conversations"] == _list(w, w.bob)
    again = _asked(w, w.bob, tag)
    assert again.status_code == 304 and not again.body
    # Ada's list of the same chat is another answer: whose read marks and whose place it shows differ.
    assert _asked(w, w.ada, tag).status_code == 200
    _say(w, w.ada, group, "at ten")
    changed = _asked(w, w.bob, tag)
    assert changed.status_code == 200 and changed.headers["ETag"] != tag
    assert "at ten" in changed.body.decode()


# --------------------------------------------------------------------------------------------------- the page

PAGE = TOLD + r"""
vm.runInThisContext(CHANNEL_SRC, { filename: 'app-channel.js' });
const seen = [];
const served = { '/vaults': { tag: '"one"', body: [{ id: 'v1' }] }, '/chat/conversations': { tag: '"c"', body: {} },
    '/shares': { tag: '"s"', body: [] } };
route = (url, opts) => {
    const at = url.replace(/^\/api/, ''), has = served[at];
    const given = (opts.headers || {})['If-None-Match'] || null;
    seen.push([at, given]);
    if (!has) return Promise.resolve(answer(200, {}));
    const same = given !== null && given === has.tag;
    return Promise.resolve({ ...answer(same ? 304 : 200, has.body), status: same ? 304 : 200, ok: !same,
        text: async () => { if (same) throw new Error('nothing to read'); return JSON.stringify(has.body); },
        headers: { get: (h) => ({ 'content-type': same ? null : 'application/json', etag: has.tag })[h.toLowerCase()] } });
};
console.error = () => {};
globalThis.errorKind = () => '';
BODY
"""


def _page(body: str):
    return _node(PAGE.replace("CHANNEL_SRC", json.dumps(CHANNEL)).replace("BODY", body), REQUESTS)


def test_the_page_asks_whether_there_is_anything_new_and_reads_what_it_has():
    out = _page(r"""
const first = await apiRequest('/vaults', { silent: true, whenFree: true });
first.push({ id: 'put there by a page' });
(await apiRequest('/vaults', { silent: true })).push({ id: 'and there by another' });
const second = await apiRequest('/vaults', { silent: true, whenFree: true });
served['/vaults'] = { tag: '"two"', body: [{ id: 'v1' }, { id: 'v2' }] };
const third = await apiRequest('/vaults', { silent: true });
const fourth = await apiRequest('/vaults');
out({ seen, second, third, fourth });
""")
    assert [given for _at, given in out["seen"]] == [None, '"one"', '"one"', '"one"', '"two"']
    assert out["second"] == [{"id": "v1"}], "what a page did to its own list is in no other's"
    assert out["third"] == out["fourth"] == [{"id": "v1"}, {"id": "v2"}]


def test_two_questions_at_once_each_read_the_list_they_asked_about():
    out = _page(r"""
await apiRequest('/vaults');
let let_go;
const plain = route;
route = (url, opts) => (let_go ? plain(url, opts) : new Promise((ok) => { let_go = () => ok(plain(url, opts)); }));
const slow = apiRequest('/vaults');         // asked with the first list's mark, answered after the next one
await settle();
served['/vaults'] = { tag: '"two"', body: [{ id: 'v2' }] };
const quick = await apiRequest('/vaults');
served['/vaults'] = { tag: '"one"', body: [{ id: 'v1' }] };
let_go();
out({ quick, slow: await slow });
""")
    assert out == {"quick": [{"id": "v2"}], "slow": [{"id": "v1"}]}


def test_only_those_lists_are_kept_and_only_for_the_session_and_only_to_a_length():
    out = _page(r"""
await apiRequest('/shares'); await apiRequest('/shares');
await apiRequest('/chat/conversations'); await apiRequest('/chat/conversations', { method: 'POST', body: '{}' });
await apiRequest('/vaults');
_sessionsEnded += 1;
await apiRequest('/vaults');
served['/vaults'] = { tag: '"long"', body: [{ id: 'x'.repeat(4 * 1024 * 1024) }] };
await apiRequest('/vaults'); await apiRequest('/vaults');
out({ seen });
""")
    assert out["seen"] == [["/shares", None], ["/shares", None], ["/chat/conversations", None],
                           ["/chat/conversations", None], ["/vaults", None], ["/vaults", None], ["/vaults", '"one"'],
                           ["/vaults", None]]
