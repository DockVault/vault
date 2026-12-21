"""How the page draws profile photos (static/js/profile-photo.js), in Node on tests/js/mini_dom.js.

  * a person given without a photo version keeps their initials, and the server is asked nothing;
  * one with a version is fetched once with the session's token, however many places draw them, a few at a time;
  * what did not come, or is not a PNG, leaves the initials, and is not asked for again at once;
  * a sign-out forgets every photo, and one still on its way is drawn for nobody;
  * the account menu offers "My photo" to the account's own session only;
  * every place that names a person passes their photo on, and no page builds a photo's address itself.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
JS = ROOT / "static" / "js"
PHOTO = (JS / "profile-photo.js").read_text(encoding="utf-8")
SINKS = ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML", "document." + "write", "ev" + "al(")


def _code(name):
    """A page script without its comment lines."""
    text = (JS / name).read_text(encoding="utf-8")
    return "\n".join(line for line in text.splitlines() if not line.strip().startswith(("//", "*", "/*")))


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const fs = require('fs'), vm = require('vm');
for (const id of ['profile-avatar', 'profile-avatar-large', 'my-photo-btn']) {
    const n = document.createElement(id === 'my-photo-btn' ? 'button' : 'div'); n.id = id;
    if (id === 'my-photo-btn') n.hidden = true;
    document.body.appendChild(n);
}
global.API_BASE = '';
global.authToken = 'the-token';
global.currentUser = { id: 'me', username: 'ada' };
const V = (c) => c.repeat(32);
const asked = [], revoked = [];
let open = 0, most = 0, made = 0;
let kind = 'image/png', ok = true, hold = null;
global.fetch = async (url, options) => {
    asked.push([url, (options.headers || {}).Authorization]);
    open += 1; most = Math.max(most, open);
    await (hold || new Promise((r) => setTimeout(r, 1)));
    open -= 1;
    return { ok, blob: async () => new Blob(['x'], { type: kind }) };
};
URL.createObjectURL = () => 'blob:' + (made += 1);
URL.revokeObjectURL = (u) => revoked.push(u);
let mine = { enabled: true, photo: null, size: 256, max_bytes: 102400 };
const calls = [];
global.apiRequest = async (path) => { calls.push(path); return mine; };
vm.runInThisContext(fs.readFileSync('static/js/people.js', 'utf8'));
vm.runInThisContext(fs.readFileSync('static/js/profile-photo.js', 'utf8'));
const P = window.ProfilePhoto;
const node = (person) => P.onto(document.createElement('span'), person);
const shown = (n) => n.querySelectorAll('img').map((i) => i.src || i.getAttribute('src'));
const settle = () => new Promise((r) => setTimeout(r, 60));
const out = (v) => console.log(JSON.stringify(v));
"""


def _node(body):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + "(async () => {\n" + body + "\n})().catch((e) => { "
                          "console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_without_a_version_nothing_is_asked_and_the_initials_stay():
    got = _node("""
const people = [{ id: 'a' }, { id: 'a', photo: null }, { id: 'a', photo: 'latest' }, { id: 'a', photo: V('a') + '/..' },
    { photo: V('a') }, { id: 'a', photo: V('a'), deleted: true }, null];
const nodes = people.map(node);
await settle();
out([asked.length, nodes.map((n) => shown(n).length + (n.classList.contains('has-photo') ? 1 : 0))]);
""")
    assert got == [0, [0] * 7]


def test_a_photo_is_fetched_once_with_the_token_and_drawn_everywhere():
    got = _node("""
const one = [1, 2, 3].map(() => node({ id: 'a', photo: V('a') }));
await settle();
const later = node({ id: 'a', photo: V('a') });
out([asked, one.map(shown), shown(later), later.classList.contains('has-photo')]);
""")
    assert got == [[["/people/a/photo/" + "a" * 32, "Bearer the-token"]], [["blob:1"]] * 3, ["blob:1"], True]


def test_a_few_are_fetched_at_a_time_and_all_come():
    got = _node("""
const all = Array.from({ length: 25 }, (_, i) => node({ id: 'p' + i, photo: V('b') }));
await new Promise((r) => setTimeout(r, 400));
out([asked.length, most, all.filter((n) => shown(n).length === 1).length]);
""")
    assert got == [25, 4, 25]


@pytest.mark.parametrize("arrange", ["ok = false;", "kind = 'text/html';", "kind = 'image/svg+xml';"],
                         ids=["refused", "a page", "an SVG"])
def test_what_did_not_come_leaves_the_initials_and_is_not_asked_for_again_at_once(arrange):
    got = _node(arrange + """
const first = node({ id: 'a', photo: V('a') });
await settle();
const again = node({ id: 'a', photo: V('a') });
await settle();
out([asked.length, made, shown(first), shown(again)]);
""")
    assert got == [1, 0, [], []]


def test_a_node_drawn_for_someone_else_meanwhile_does_not_get_the_first_ones_photo():
    got = _node("""
const n = node({ id: 'a', photo: V('a') });
P.onto(n, { id: 'b' });
await settle();
out([shown(n), n.classList.contains('has-photo')]);
""")
    assert got == [[], False]


def test_a_sign_out_forgets_every_photo_and_drops_one_on_its_way():
    got = _node("""
const kept = node({ id: 'a', photo: V('a') });
await settle();
let let_go; hold = new Promise((r) => { let_go = r; });
const late = node({ id: 'b', photo: V('b') });
P.reset();
let_go(); hold = null;
await settle();
const before = asked.length;
node({ id: 'a', photo: V('a') });
await settle();
out([shown(kept), revoked, shown(late), made, asked.length - before]);
""")
    assert got == [["blob:1"], ["blob:1"], [], 2, 1], "the late one made no picture; the first is fetched anew"


@pytest.mark.parametrize("session", ["{}", "null", "{ is_temp_session: true }"], ids=["own", "not known", "temporary"])
def test_a_page_drawn_before_the_sessions_answer_keeps_its_photos(session):
    """After a refresh the page draws its people first and learns whose session it is afterwards."""
    got = _node(f"""
const drawn = node({{ id: 'z', photo: V('e') }});
await settle();
const six = Array.from({{ length: 6 }}, (_, i) => node({{ id: 'p' + i, photo: V('b') }}));
await P.sessionKnown({session});
await settle();
out([shown(drawn).length, six.map((n) => shown(n).length), revoked]);
""")
    assert got == [1, [1] * 6, []]


def test_what_is_drawn_has_the_pages_own_type():
    got = _node("""
kind = 'image/png; charset=x';
const types = [];
URL.createObjectURL = (b) => { types.push(b.type); return 'blob:1'; };
node({ id: 'a', photo: V('a') });
await settle();
out(types);
""")
    assert got == ["image/png"]


def test_after_a_sign_out_the_menu_offers_nothing_until_the_next_sessions_answer():
    got = _node("""
mine = { enabled: true, photo: V('d') };
await P.sessionKnown({});
P.reset();
const item = document.getElementById('my-photo-btn');
const after = item.hidden;
// A session found to be a temporary credential's, without a sign-out between.
await P.sessionKnown({});
const again = item.hidden;
await P.sessionKnown({ is_temp_session: true });
out([after, again, item.hidden, shown(document.getElementById('profile-avatar')).length]);
""")
    assert got == [True, False, True, 0]


@pytest.mark.parametrize("session,state,offered", [
    ("{}", "{ enabled: true, photo: null }", True), ("{}", "{ enabled: false, photo: V('c') }", True),
    ("{}", "{ enabled: false, photo: null }", False), ("{ is_temp_session: true }", "{ enabled: true }", False),
    ("{ is_scoped_temp: true }", "{ enabled: true }", False), ("null", "{ enabled: true }", False),
], ids=["on", "off with a photo to remove", "off", "temporary", "scoped", "not known"])
def test_my_photo_is_offered_to_the_accounts_own_session_only(session, state, offered):
    got = _node(f"""
mine = {state};
await P.sessionKnown({session});
await settle();
const item = document.getElementById('my-photo-btn');
const during = !item.hidden;
P.reset();
out([during, item.hidden, calls.length, asked.length]);
""")
    own = session == "{}"
    assert got == [offered, True, 1 if own else 0, 0], "turned off: nothing is fetched"


def test_the_menus_avatar_shows_the_persons_own_and_survives_its_initials_being_written_again():
    got = _node("""
mine = { enabled: true, photo: V('d') };
await P.sessionKnown({});
await settle();
const small = document.getElementById('profile-avatar');
const first = shown(small);
small.textContent = 'AD';
P.redraw();
const second = shown(small);
P.reset();
out([asked.map((a) => a[0]), first, second, shown(small)]);
""")
    assert got == [["/people/me/photo/" + "d" * 32], ["blob:1"], ["blob:1"], []]


def test_the_square_stays_inside_the_picture():
    got = _node("""
const b = { width: 400, height: 200 };
const s = (x, y, zoom) => { const q = P.square({ bitmap: b, x, y, zoom }); return [q.left, q.top, q.side]; };
out([s(200, 100, 1), s(-50, 900, 1), s(9999, 100, 1), s(0, 0, 4), s(400, 200, 4)]);
""")
    assert got == [[100, 0, 200], [0, 0, 200], [200, 0, 200], [0, 0, 50], [350, 150, 50]]


def test_the_module_never_parses_markup_and_is_the_only_one_that_builds_a_photos_address():
    for sink in SINKS:
        assert sink not in PHOTO, sink
    for path in sorted(JS.glob("*.js")):
        built = re.search(r"/people/\$\{|/photo/", _code(path.name))
        assert bool(built) == (path.name == "profile-photo.js"), path.name


# Every place that draws a person from an answer that may carry their photo, by the words that pass it on.
@pytest.mark.parametrize("script,words", [
    ("chat.js", ["{ id: person.id, username: person.username, photo: person.photo }", "photo: photoIn(c, m.sender_id)",
                 "{ id: p.id, username: p.username, photo: p.photo }"]),
    ("calls.js", ["window.ProfilePhoto.onto(a, person)", "bigAvatar(peer,", "bigAvatar(call.peer,"]),
    ("group_calls.js", ["window.ProfilePhoto.onto(avatar, memberOf(call.conversationId, userId))"]),
    ("rooms.js", ["{ id: p.id, username: p.username, photo: p.photo }", "name.append(face(p)",
                  "row.appendChild(face(p))", "row.append(radio, face(p)"]),
    ("search.js", ["{ id: p.id, username: p.username, photo: p.photo }"]),
    ("app.js", ["{ id: u.id, username: u.username, photo: u.photo }", "ProfilePhoto.sessionKnown(sessionAccess)",
                "ProfilePhoto.reset()", "ProfilePhoto.redraw()"]),
    ("people.js", ["window.ProfilePhoto.onto(avatar, p)", "data-person-photo"]),
])
def test_each_place_that_names_a_person_passes_their_photo_on(script, words):
    code = _code(script)
    for w in words:
        assert w in code, (script, w)


def test_a_notice_shows_no_photo():
    worker = (JS / "download-sw.js").read_text(encoding="utf-8")
    assert "/people/" not in worker and "photo" not in worker.lower()
