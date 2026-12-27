"""The welcome tour: a few slides over the web app the first time an account signs in (static/js/welcome-tour.js).

The server keeps when the account first closed it with its display preferences (``welcome_tour_seen_at``):
POST /users/me/welcome-tour/seen keeps the time (the first one), GET /users/me/preferences reads it back, PUT cannot
set it, every account keeps its own, and a temporary credential is refused. These run on a throwaway SQLite
database.

The page loads the tour from a file of its own (the CSP runs no inline script) with its own stylesheet, offers it
again from the account menu, and builds it element by element. Its own functions run in Node on the small document
of tests/js/mini_dom.js, against a stand-in for the server: it opens for an account that has not seen it, not for
one that has, never for a temporary credential, and Skip, Escape and the last button keep it seen.
"""
import inspect
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import surfaces  # noqa: E402
from app.core.models import RoleEnum, User, UserPreference  # noqa: E402
import _page_files as pf

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
INDEX = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
JS_PATH = ROOT / "static" / "js" / "welcome-tour.js"
CSS_PATH = ROOT / "static" / "css" / "welcome-tour.css"
SEEN = "welcome_tour_seen_at"
ROUTE = "/users/me/welcome-tour/seen"


# --------------------------------------------------------------------------- the server keeps it

@pytest.fixture
def db():
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'tour.db'}")
        for model in (User, UserPreference):
            model.__table__.create(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        yield session
        session.close()
        engine.dispose()


def _person(db, name, role=RoleEnum.USER):
    user = User(id=uuid.uuid4(), username=name, email=f"{name}@example.com", password_hash="x", role=role,
                is_active=True)
    db.add(user)
    db.commit()
    return user


def _prefs(db, user):
    return run_coroutine(api.get_my_preferences(current_user=user, db=db))


def test_the_route_is_the_accounts_own_and_on_every_surface():
    found = [r for r in api.app.router.routes if getattr(r, "path", None) == ROUTE]
    assert len(found) == 1 and found[0].methods == {"POST"}
    route = found[0]
    assert not inspect.iscoroutinefunction(route.endpoint)
    assert api.get_current_user in {d.call for d in route.dependant.dependencies}
    assert "{" not in ROUTE, "no account is named: the caller's own"
    assert surfaces.ROUTES["POST " + ROUTE] == surfaces.BOTH
    assert surfaces.ROUTES["GET /users/me/preferences"] == surfaces.BOTH


def test_closing_the_tour_is_kept_with_the_preferences_and_read_back(db):
    ada = _person(db, "ada")
    db.add(UserPreference(user_id=ada.id, preferences={"theme": "dark", "ui": "v1"}))
    db.commit()
    assert SEEN not in _prefs(db, ada)
    answer = api.mark_welcome_tour_seen(current_user=ada, db=db)
    when = answer[SEEN]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", when), when
    db.expire_all()
    assert _prefs(db, ada) == {"theme": "dark", "ui": "v1", SEEN: when}      # the other preferences are kept
    # Closed again (the tour opened again from the menu, or a second tab): the first time stays.
    db.query(UserPreference).filter(UserPreference.user_id == ada.id).one().preferences = {
        "theme": "dark", "ui": "v1", SEEN: "2026-01-02T03:04:05Z"}
    db.commit()
    assert api.mark_welcome_tour_seen(current_user=ada, db=db) == {SEEN: "2026-01-02T03:04:05Z"}


def test_an_account_without_preferences_gets_a_row(db):
    bob = _person(db, "bob")
    assert db.query(UserPreference).count() == 0
    when = api.mark_welcome_tour_seen(current_user=bob, db=db)[SEEN]
    db.expire_all()
    assert db.query(UserPreference).filter(UserPreference.user_id == bob.id).one().preferences == {SEEN: when}


def test_each_account_keeps_its_own(db):
    ada, bob = _person(db, "ada"), _person(db, "bob")
    api.mark_welcome_tour_seen(current_user=ada, db=db)
    db.expire_all()
    assert SEEN in _prefs(db, ada)
    assert SEEN not in _prefs(db, bob), "one account closing the tour does not close it for another"
    api.mark_welcome_tour_seen(current_user=bob, db=db)
    db.expire_all()
    assert db.query(UserPreference).count() == 2
    assert {r.user_id for r in db.query(UserPreference).all()} == {ada.id, bob.id}


def test_a_temporary_credential_is_refused_and_nothing_is_kept(db):
    ada = _person(db, "ada")
    ada._is_temp_session = True
    with pytest.raises(HTTPException) as refused:
        api.mark_welcome_tour_seen(current_user=ada, db=db)
    assert refused.value.status_code == 403
    assert db.query(UserPreference).count() == 0


def test_put_cannot_set_it_and_only_a_time_of_that_shape_is_read():
    assert SEEN not in api.PreferencesUpdate.model_fields
    assert api.PreferencesUpdate(**{SEEN: "2026-12-03T09:00:00Z"}).model_dump(exclude_none=True) == {}
    assert api._sanitize_preferences({SEEN: "2026-12-03T09:00:00Z", "ui": "v2"}) == {SEEN: "2026-12-03T09:00:00Z",
                                                                                   "ui": "v2"}
    for bad in ("2026-12-03", "2026-12-03T09:00:00", "2026-12-03T09:00:00Z<b>", "yes", 1, True, None, ["x"]):
        assert SEEN not in api._sanitize_preferences({SEEN: bad}), bad


def test_put_keeps_it(db):
    ada = _person(db, "ada")
    when = api.mark_welcome_tour_seen(current_user=ada, db=db)[SEEN]
    db.expire_all()
    kept = run_coroutine(api.update_my_preferences(update=api.PreferencesUpdate(theme="light"), current_user=ada, db=db))
    assert kept == {SEEN: when, "theme": "light"}


@pytest.mark.parametrize("stored", [None, {"theme": "dark"}])
def test_the_row_it_merges_into_is_read_locked_for_writing(db, stored):
    ada = _person(db, "ada")
    if stored is not None:
        db.add(UserPreference(user_id=ada.id, preferences=stored))
        db.commit()
    reads = []

    @sa.event.listens_for(db, "do_orm_execute")
    def _read(state):
        if state.is_select and UserPreference.__mapper__ in state.all_mappers:
            reads.append(state.statement._for_update_arg)
    api.mark_welcome_tour_seen(current_user=ada, db=db)
    # A preference saved meanwhile (PUT /users/me/preferences locks the same row) waits, and is not written over.
    assert reads, "the row is read"
    assert all(lock is not None and not lock.read for lock in reads), reads


@pytest.mark.parametrize("theirs, kept", [({"theme": "dark", "ui": "v1"}, None),
                                          ({SEEN: "2026-01-02T03:04:05Z", "theme": "light"}, "2026-01-02T03:04:05Z")])
def test_a_row_another_request_made_meanwhile_gets_the_time_and_keeps_its_preferences(db, theirs, kept):
    ada = _person(db, "ada")
    other = sessionmaker(bind=db.get_bind())()
    made = []

    # Between this request's read (no row yet) and its write, another request (a second tab, say) makes the row.
    @sa.event.listens_for(db, "before_flush")
    def _meanwhile(session, flush_context, instances):
        if not made:
            made.append(True)
            other.add(UserPreference(user_id=ada.id, preferences=dict(theirs)))
            other.commit()
    try:
        answer = api.mark_welcome_tour_seen(current_user=ada, db=db)
    finally:
        other.close()
    assert made
    db.expire_all()
    row = db.query(UserPreference).filter(UserPreference.user_id == ada.id).one()
    when = kept or answer[SEEN]
    assert answer == {SEEN: when}
    assert row.preferences == dict(theirs, **{SEEN: when})


# --------------------------------------------------------------------------- the page

def test_the_page_loads_the_tour_from_files_and_offers_it_again_in_the_menu():
    assert pf.count(INDEX, "/static/js/welcome-tour.js") == 1
    assert pf.at(INDEX, "/static/js/app.js") < pf.at(INDEX, "/static/js/welcome-tour.js")
    links = re.findall(r'<link rel="stylesheet" href="/static/css/([a-z0-9-]+)\.css', INDEX)
    assert links.count("welcome-tour") == 1 and links.index("welcome-tour") < links.index("mobile")
    menu = INDEX[INDEX.index('<div class="profile-menu">'):INDEX.index("</nav>", INDEX.index('<div class="profile-menu">'))]
    item = re.search(r'<button class="profile-dropdown-item" id="welcome-tour-btn" type="button" hidden>(.*?)</button>',
                     menu, re.S)
    assert item and "<span>Take the tour</span>" in item.group(1), "hidden until the session is the account's own"


def test_the_policy_runs_the_tours_file_and_no_inline_script():
    source = inspect.getsource(api)
    policy = source[source.index("csp_directives = ["):source.index("]", source.index("csp_directives = ["))]
    script_src = re.search(r'"(script-src[^"]*)"', policy).group(1)
    assert script_src.split() == ["script-src", "'self'"], script_src   # the tour's same-origin file only
    assert "unsafe-inline" not in script_src and "unsafe-eval" not in script_src


# What would write markup, run text as code, or set a style attribute: none of it is in the tour.
_SINKS = ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML", "document." + "write", "ev" + "al(",
          "new " + "Function", "setAttribute('style'", 'setAttribute("style"', ".css" + "Text", "javascript" + ":")


def test_the_tour_builds_elements_and_writes_no_markup():
    js, css = JS_PATH.read_text(encoding="utf-8"), CSS_PATH.read_text(encoding="utf-8")
    for sink in _SINKS:
        assert sink not in js, sink
    assert re.search(r"\son[a-z]+\s*=", js) is None, "no inline handler"
    assert re.search(r"\.on[a-z]+\s*=", js) is None, "handlers are added with addEventListener"
    assert "createElement(" in js and "textContent" in js and "addEventListener(" in js
    # Nothing is fetched from elsewhere: no address, no import, no font or picture.
    assert "http" not in css and "@import" not in css and "url(" not in css
    assert re.search(r"https?://", js.replace("http://www.w3.org/2000/svg", "")) is None
    for text in (js, css):
        assert "\r" not in text


def _layers_of(selector: str) -> list:
    """The z-index of every rule of the page's stylesheets whose selector names ``selector``."""
    found = []
    for sheet in (ROOT / "static" / "css").glob("*.css"):
        for head, body in re.findall(r"([^{}]+)\{([^{}]*)\}", sheet.read_text(encoding="utf-8")):
            if selector in head:
                found += [int(v) for v in re.findall(r"z-index\s*:\s*(\d+)", body)]
    return found


def test_the_tour_stays_under_the_session_warning_and_over_the_trays():
    css = CSS_PATH.read_text(encoding="utf-8")
    layers = [int(v) for v in re.findall(r"z-index\s*:\s*(\d+)", css)]
    assert layers and max(layers) < 10500
    tour = _layers_of(".wt-root")
    trays = _layers_of("#upload-tray") + _layers_of("#download-tray")
    assert tour and trays and min(tour) > max(trays), "the trays are dimmed with the app, never above the tour"
    # Stepped aside for a dialog of the app, it is hidden for good: its display does not win over [hidden].
    assert re.search(r"\.wt-root\[hidden\]\s*\{\s*display:\s*none;", css)


def _palette(sheet: str, selector: str) -> dict:
    """The colour tokens of the first rule of ``sheet`` that is exactly ``selector``."""
    text = (ROOT / "static" / "css" / sheet).read_text(encoding="utf-8")
    start = re.search(r"(?m)^" + re.escape(selector) + r"\s*\{", text).end()
    return dict(re.findall(r"(--[a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b", text[start:text.index("}", start)]))


def _contrast(a: str, b: str) -> float:
    def lum(colour):
        def channel(c):
            c = int(colour[c:c + 2], 16) / 255
            return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
        return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_the_small_words_and_the_dots_stand_out_from_the_card_in_both_skins_and_themes():
    css = CSS_PATH.read_text(encoding="utf-8")
    eyebrow = re.search(r"\.wt-eyebrow\s*\{[^}]*?[^-]color:\s*var\((--[a-z0-9-]+)\)", css).group(1)
    dot = re.search(r"\.wt-dot::before\s*\{[^}]*?background:\s*var\((--[a-z0-9-]+)\)", css).group(1)
    classic_light = _palette("theme.css", ":root")
    classic_dark = dict(classic_light, **_palette("theme.css", '[data-theme="dark"]'))
    console_light = dict(classic_light, **_palette("ui-v2.css", ":root"))
    console_dark = dict(classic_dark, **_palette("ui-v2.css", '[data-theme="dark"]'))
    for name, tokens in (("classic light", classic_light), ("classic dark", classic_dark),
                         ("console light", console_light), ("console dark", console_dark)):
        card = tokens["--surface-0"]
        # The eyebrow is small text (WCAG 1.4.3: 4.5 to 1); an inactive dot is a control's only mark (1.4.11: 3 to 1).
        assert _contrast(tokens[eyebrow], card) >= 4.5, (name, eyebrow)
        assert _contrast(tokens[dot], card) >= 3, (name, dot)


# --------------------------------------------------------------------------- the tour itself, in Node

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document, store: dom_store } = dom.install();
document.removeEventListener = (t, f) => { document.listeners[t] = (document.listeners[t] || []).filter((x) => x !== f); };
// Observers that a test sets off by hand: changed(target) calls back each one watching `target`.
const observers = [];
global.MutationObserver = class {
    constructor(cb) { this.cb = cb; this.on = false; observers.push(this); }
    observe(target, options) { this.target = target; this.options = options; this.on = true; }
    disconnect() { this.on = false; }
};
const changed = (target) => observers.filter((o) => o.on && o.target === target).forEach((o) => o.cb([], o));
const watching = (target) => observers.filter((o) => o.on && o.target === target).length;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fs = require('fs');
const vm = require('vm');
const screen = document.createElement('div'); screen.id = 'dashboard-screen'; document.body.appendChild(screen);
const brand = document.createElement('nav'); brand.className = 'navbar'; screen.appendChild(brand);
const name = document.createElement('span'); name.setAttribute('data-brand-name', ''); name.textContent = 'Acme Vault';
brand.appendChild(name);
const item = document.createElement('button'); item.id = 'welcome-tour-btn'; item.hidden = true; screen.appendChild(item);
const asked = [];
let answers = {};
global.apiRequest = async (path, options) => {
    const method = (options || {}).method || 'GET';
    asked.push(method + ' ' + path);
    const key = method + ' ' + path;
    if (!Object.prototype.hasOwnProperty.call(answers, key)) throw new Error('Not arranged: ' + key);
    if (answers[key] instanceof Error) throw answers[key];
    return answers[key];
};
const refused = (status) => Object.assign(new Error('refused'), { status });
// As static/js/account-menu.js shows an entry while the menu is closed.
global.AccountMenu = { show(id, on) { const n = document.getElementById(id); if (n) n.hidden = !on; } };
// The tour's file loaded once more: a new page in the same browser (its storage kept).
const reload = () => { vm.runInThisContext(fs.readFileSync('static/js/welcome-tour.js', 'utf8'), { filename: 'welcome-tour.js' });
                       return window.WelcomeTour; };
const notes = () => Object.keys(dom_store).filter((k) => k.startsWith('welcome-tour-closed:'));
global.currentUser = { id: 'u-1', username: 'ada', role: 'user', sftp_enabled: true };
global.state = { userPreferences: {} };
const went = [];
global.navigateToSection = (s) => went.push(s);
vm.runInThisContext(fs.readFileSync('static/js/welcome-tour.js', 'utf8'), { filename: 'welcome-tour.js' });
const T = window.WelcomeTour;
const root = () => document.getElementById('welcome-tour');
const card = () => document.querySelector('.wt-card');
// The shown slide's words (every slide's words also sit, hidden, in .wt-sizer; this DOM lists in the order made).
const texts = () => ({ eyebrow: document.querySelector('.wt-copy .wt-eyebrow').textContent,
                       title: document.querySelector('.wt-copy .wt-title').textContent,
                       text: document.querySelector('.wt-copy .wt-text').textContent });
const arrange = (prefs, session, extra) => {
    answers = Object.assign({
        'GET /auth/session': session || { is_temp_session: false, is_scoped_temp: false },
        'GET /users/me/preferences': prefs,
        'GET /zk-enabled': { zero_knowledge_enabled: true },
        'GET /health': { sftp: 'listening' },
        'GET /public-link-policy': { enabled: true, tags: [{ targets: ['file'] }] },
        'GET /receiver-policy': { enabled: true, tags: [{ id: 't' }] },
        'GET /auth/policy': { methods: { passkeys: true } },
        'GET /account/plan': { limits: { vaults: 10, storage_bytes: 50 * 1024 ** 3 }, exempt: false,
                               use: { vaults: 2, storage_bytes: 4 * 1024 ** 3, stored_bytes: 5860 } },
        'GET /share-policy': { sharing_enabled: true, tags: [{ id: 't', name: 'Normal',
                               allowed_audiences: ['users', 'anyone_internal'], allow_view_only: true,
                               force_view_only: false, view_only_preview: true, allow_custom: true }] },
        'GET /users/me/second-factor': { enrolled: false, status: 'not_setup', password_to_type: true, passkeys: 0 },
        'POST /users/me/welcome-tour/seen': { welcome_tour_seen_at: '2026-12-03T09:00:00Z' },
    }, extra || {});
};
const out = (v) => console.log(JSON.stringify(v));
"""


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the tour's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + "(async () => {\n" + body + "\n})().catch((e) => { "
                          "console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT),
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_it_opens_for_an_account_that_has_not_seen_it_and_skip_keeps_it_seen():
    got = _node("""
arrange({ theme: 'dark' });
const opened = await T.afterSignIn();
const c = card();
const first = { opened, open: T.isOpen(), role: c.getAttribute('role'), modal: c.getAttribute('aria-modal'),
    labelled: c.getAttribute('aria-labelledby'), titleId: document.querySelector('.wt-copy .wt-title').id,
    described: c.getAttribute('aria-describedby'), textId: document.querySelector('.wt-copy .wt-text').id,
    stageHidden: document.querySelector('.wt-stage').getAttribute('aria-hidden'),
    dots: document.querySelectorAll('.wt-dot').map((d) => d.getAttribute('aria-label')),
    current: document.querySelectorAll('.wt-dot').map((d) => d.getAttribute('aria-current')),
    live: document.querySelector('.wt-sr-only').textContent, focused: document.activeElement === document.querySelector('.wt-next'),
    menu: item.hidden, words: texts(), back: document.querySelector('.wt-back').textContent };
document.querySelector('.wt-back').click();         // Skip
await new Promise((r) => setTimeout(r, 0));
out({ first, after: { open: T.isOpen(), root: !!root(), saved: asked.filter((a) => a.startsWith('POST')),
      prefs: state.userPreferences, went, notes: notes() } });
""")
    first = got["first"]
    assert first["opened"] is True and first["open"] is True
    assert (first["role"], first["modal"]) == ("dialog", "true")
    assert first["labelled"] == first["titleId"] == "welcome-tour-title"
    assert first["described"] == first["textId"] == "welcome-tour-text", "the slide's words are read with the dialog"
    assert first["stageHidden"] == "true", "the preview is decorative"
    assert len(first["dots"]) == 6 and first["dots"][0] == "Slide 1 of 6: Your files, in vaults"
    assert first["current"] == ["step", None, None, None, None, None]
    assert first["live"] == ("Slide 1 of 6: Your files, in vaults. Keep your files in vaults, sorted into folders. "
                             "Find a file by its name, and open photos, PDFs, videos and text files in a preview.")
    assert first["focused"] is True
    assert first["menu"] is False, "Take the tour is offered to the account's own session"
    assert first["words"]["eyebrow"] == "Welcome to Acme Vault"
    assert first["back"] == "Skip"
    assert got["after"] == {"open": False, "root": False, "saved": ["POST /users/me/welcome-tour/seen"],
                            "prefs": {"welcome_tour_seen_at": "2026-12-03T09:00:00Z"}, "went": [], "notes": []}


def test_it_does_not_open_for_an_account_that_has_seen_it_nor_for_a_temporary_credential():
    got = _node("""
arrange({ welcome_tour_seen_at: '2026-11-30T08:00:00Z' });
const seen = await T.afterSignIn();
const seenMenu = item.hidden;
arrange({}, { is_temp_session: true, is_scoped_temp: false });
const temporary = await T.afterSignIn();
const tempMenu = item.hidden;
arrange({}, { is_temp_session: true, is_scoped_temp: true });
const scoped = await T.afterSignIn();
out({ seen, seenMenu, temporary, tempMenu, scoped, open: T.isOpen(), saved: asked.filter((a) => a.startsWith('POST')) });
""")
    assert got == {"seen": False, "seenMenu": False, "temporary": False, "tempMenu": True, "scoped": False,
                   "open": False, "saved": []}


def test_the_session_says_whether_the_page_is_the_administration_on_demand(db, monkeypatch):
    from app.core.config import settings

    ada = _person(db, "ada", RoleEnum.ADMIN)
    said = lambda: run_coroutine(api.get_session_access(current_user=ada, db=db))["admin_on_demand"]  # noqa: E731
    monkeypatch.setattr(settings, "admin_surface", "combined")
    assert said() is False
    monkeypatch.setattr(surfaces, "_declared", surfaces.ADMIN)
    assert said() is False, "a combined deployment serves every route on one surface: the app itself"
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    assert said() is True, "the administration's own process, run on demand"
    monkeypatch.setattr(surfaces, "_declared", None)
    assert said() is False, "the web address beside it: the user surface"


def test_it_does_not_open_by_itself_on_the_administration_on_demand_but_the_menu_still_has_it():
    got = _node("""
arrange({}, { is_temp_session: false, is_scoped_temp: false, admin_on_demand: true });
const opened = await T.afterSignIn();
const menu = item.hidden;
item.click();
await sleep(0);
const replay = T.isOpen();
document.querySelector('.wt-close').click();
await sleep(0);
out({ opened, menu, replay, saved: asked.filter((a) => a.startsWith('POST')) });
""")
    assert got == {"opened": False, "menu": False, "replay": True, "saved": []}


def test_a_browser_driven_by_automation_is_not_shown_it_unasked():
    got = _node("""
Object.defineProperty(globalThis, 'navigator', { value: { webdriver: true }, configurable: true });
arrange({});
const opened = await T.afterSignIn();
out({ opened, open: T.isOpen(), menu: item.hidden });
""")
    assert got == {"opened": False, "open": False, "menu": False}


def test_the_keys_move_between_slides_escape_closes_and_the_last_button_opens_the_vaults():
    got = _node("""
arrange({});
await T.afterSignIn();
const key = (k, shift) => root().dispatch('keydown', { key: k, shiftKey: !!shift });
key('ArrowLeft');                                   // nothing before the first
const atStart = T.current();
key('ArrowRight'); key('ArrowRight');
const third = { at: T.current(), words: texts(), live: document.querySelector('.wt-sr-only').textContent,
                current: document.querySelectorAll('.wt-dot').map((d) => d.getAttribute('aria-current')),
                back: document.querySelector('.wt-back').textContent };
document.querySelectorAll('.wt-dot')[5].click();
const last = { at: T.current(), next: document.querySelector('.wt-next').textContent, words: texts() };
key('ArrowRight');                                  // nothing after the last
const stillLast = T.current();
// Tab goes round: from the last button to the first, and back.
document.querySelector('.wt-next').focus();
key('Tab');
const wrapped = document.activeElement === document.querySelector('.wt-close');
key('Tab', true);
const wrappedBack = document.activeElement === document.querySelector('.wt-next');
document.querySelector('.wt-next').click();
await new Promise((r) => setTimeout(r, 0));
const done = { open: T.isOpen(), saved: asked.filter((a) => a.startsWith('POST')).length, went };
// Opened again from the menu: Escape closes it, and nothing is kept this time.
T.open({ features: {}, first: false });
key('Escape');
await new Promise((r) => setTimeout(r, 0));
out({ atStart, third, last, stillLast, wrapped, wrappedBack, done,
      again: { open: T.isOpen(), saved: asked.filter((a) => a.startsWith('POST')).length } });
""")
    assert got["atStart"] == 0
    assert got["third"]["at"] == 2 and got["third"]["words"]["eyebrow"] == "3 of 6"
    assert got["third"]["words"]["title"] == "Zero-knowledge vaults"
    assert got["third"]["live"] == ("Slide 3 of 6: Zero-knowledge vaults. A zero-knowledge vault is encrypted in "
                                    "your browser, so the server never sees its files or their names. Only you and "
                                    "the people you add hold its key.")
    assert got["third"]["current"] == [None, None, "step", None, None, None]
    assert got["third"]["back"] == "Back"
    assert got["last"]["at"] == 5 and got["last"]["next"] == "Open my vaults"
    assert got["last"]["words"]["title"] == "See what happens, know your plan"
    assert ("Your plan: 2 of 10 vaults, and 4 GB of 50 GB set aside for your vaults (5.7 KB stored in them)."
            in got["last"]["words"]["text"])
    assert got["stillLast"] == 5 and got["wrapped"] is True and got["wrappedBack"] is True
    assert got["done"] == {"open": False, "saved": 1, "went": ["vaults"]}
    assert got["again"] == {"open": False, "saved": 1}


def test_the_focus_is_never_left_on_skip_nor_lost_to_the_page():
    got = _node("""
const profile = document.createElement('button'); profile.id = 'profile-btn'; document.body.appendChild(profile);
const key = (k) => root().dispatch('keydown', { key: k });
arrange({});
// After a sign-in the focus is wherever the app left it: the first tour did not open from there.
const elsewhere = document.createElement('button'); screen.appendChild(elsewhere); elsewhere.focus();
await T.afterSignIn();
// Back pressed to the first slide becomes Skip: the focus moves on to Next, so a second press does not end the tour.
document.querySelector('.wt-next').click();
const backButton = document.querySelector('.wt-back');
backButton.focus();
backButton.click();
const toFirst = { at: T.current(), back: backButton.textContent,
                  onNext: document.activeElement === document.querySelector('.wt-next') };
// And from the second slide with the arrow key, the focus on Back the same.
key('ArrowRight');
backButton.focus();
key('ArrowLeft');
const byKey = document.activeElement === document.querySelector('.wt-next');
// Back from a later slide keeps the focus on Back.
key('ArrowRight'); key('ArrowRight');
backButton.focus();
backButton.click();
const stays = document.activeElement === backButton;
document.querySelector('.wt-close').click();
await sleep(0);
const firstTour = document.activeElement === profile;
// Opened again with the focus on the page: back to the account menu's button too.
document.body.focus();
T.open({ features: {}, first: false });
key('Escape');
const fromPage = document.activeElement === profile;
// Opened from a button: back to it.
const opener = document.createElement('button'); document.body.appendChild(opener); opener.focus();
T.open({ features: {}, first: false });
key('Escape');
out({ toFirst, byKey, stays, firstTour, fromPage, fromButton: document.activeElement === opener });
""")
    assert got["toFirst"] == {"at": 0, "back": "Skip", "onNext": True}
    assert got["byKey"] is True and got["stays"] is True
    assert got["firstTour"] is True, "the first tour, opened by itself, gives the focus to the account menu's button"
    assert got["fromPage"] is True and got["fromButton"] is True


def test_every_slides_words_hold_the_place_so_the_card_keeps_one_height():
    got = _node("""
arrange({});
await T.afterSignIn();
const words = document.querySelector('.wt-words');
const sizer = document.querySelector('.wt-sizer');
const shape = () => ({
    order: words.children.map((c) => c.className.split(' ')[0]),
    hidden: sizer.getAttribute('aria-hidden'),
    slides: sizer.children.map((s) => ({ cls: s.className, kinds: s.children.map((c) => c.className),
        eyebrow: s.children[0].textContent, title: s.children[1].textContent, text: s.children[2].textContent })),
    ids: sizer.querySelectorAll('[id]').length, controls: sizer.querySelectorAll('button').length,
    shown: texts(),
});
const first = shape();
document.querySelectorAll('.wt-dot')[3].click();
const later = shape();
const said = [];
for (let i = 0; i < 6; i++) { document.querySelectorAll('.wt-dot')[i].click(); said.push(texts()); }
out({ first, later, said, sameSizer: document.querySelector('.wt-sizer') === sizer });
""")
    first, later, said = got["first"], got["later"], got["said"]
    assert len(said) == 6 and len({s["title"] for s in said}) == 6
    for shape in (first, later):
        assert shape["order"] == ["wt-copy", "wt-sizer"], "the shown words come first, in the same place as the rest"
        assert shape["hidden"] == "true", "a screen reader hears the shown slide only"
        assert shape["ids"] == 0 and shape["controls"] == 0, "no second title to label the dialog, nothing to reach"
        assert [s["cls"] for s in shape["slides"]] == ["wt-sizer-slide"] * 6
        assert all(s["kinds"] == ["wt-eyebrow", "wt-title", "wt-text"] for s in shape["slides"])
        assert [{k: s[k] for k in ("eyebrow", "title", "text")} for s in shape["slides"]] == said
    assert first["shown"] == said[0] and later["shown"] == said[3]
    assert got["sameSizer"] is True, "made once when the tour opens, not again on each slide"


def _top_level_rules(path: Path) -> list:
    """Each rule of ``path`` outside any @media or other block, as (its selectors, its declarations)."""
    css = re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.S)
    rules, depth, start, opened = [], 0, 0, 0
    for i, ch in enumerate(css):
        if ch == "{":
            if depth == 0:
                head, opened = css[start:i].strip(), i + 1
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                if not head.startswith("@"):
                    rules.append((head, css[opened:i]))
                start = i + 1
    return rules


def test_the_words_share_one_cell_and_the_account_menu_scrolls_in_a_short_window():
    rules = _top_level_rules(CSS_PATH)

    def body(selector):
        found = [b for h, b in rules if [s.strip() for s in h.split(",")] == selector.split(", ")]
        assert len(found) == 1, selector
        return found[0]
    assert re.search(r"display:\s*grid", body(".wt-words"))
    assert re.search(r"grid-area:\s*1\s*/\s*1", body(".wt-words > .wt-copy, .wt-words > .wt-sizer"))
    sizer = body(".wt-sizer")
    assert re.search(r"display:\s*grid", sizer) and re.search(r"visibility:\s*hidden", sizer)
    assert re.search(r"grid-area:\s*1\s*/\s*1", body(".wt-sizer > *"))
    # The account menu, where the tour is offered again, is no taller than the window at any width, and its list of
    # items scrolls when there is no room for all of them.
    def rule(sheet, selector):
        found = [b for h, b in _top_level_rules(ROOT / "static" / "css" / sheet) if h == selector]
        assert len(found) == 1, (sheet, selector)
        return found[0]
    assert re.search(r"max-height:\s*calc\(100dvh - var\(--navbar-height\)", rule("mobile.css", ".profile-dropdown"))
    assert re.search(r"overflow-y:\s*auto", rule("account-menu.css", ".profile-dropdown-items"))


def test_on_a_short_screen_the_preview_gives_way_before_the_card_scrolls():
    css = re.sub(r"/\*.*?\*/", "", CSS_PATH.read_text(encoding="utf-8"), flags=re.S)
    short = re.search(r"@media\s*\(max-height:\s*620px\)\s*\{((?:[^{}]*\{[^{}]*\})*)[^{}]*\}", css)
    assert short, "the short-screen rules"
    stage = re.search(r"\.wt-stage\s*\{([^}]*)\}", short.group(1))
    assert stage, "the preview's rule on a short screen"
    # The card is a column held to the window (max-height): a stage that may shrink keeps the words, the buttons and
    # the close button in view; the floor keeps the top of the preview.
    assert re.search(r"flex-shrink:\s*1\b", stage.group(1))
    floor = re.search(r"min-height:\s*(\d+)px", stage.group(1))
    assert floor and 48 <= int(floor.group(1)) <= 150
    card = re.search(r"(?m)^\.wt-card\s*\{([^}]*)\}", css).group(1)
    assert re.search(r"display:\s*flex", card) and re.search(r"flex-direction:\s*column", card)
    assert re.search(r"max-height:\s*calc\(100dvh", card)


def test_a_dialog_of_the_app_comes_first_before_and_while_the_tour_is_open():
    got = _node("""
arrange({});
// The account menu's button, where a close would send the focus if it did not leave it to the dialog.
const profile = document.createElement('button'); profile.id = 'profile-btn'; document.body.appendChild(profile);
const next = () => document.querySelector('.wt-next');
const modal = document.createElement('div'); modal.className = 'modal active'; document.body.appendChild(modal);
const inModal = document.createElement('button'); modal.appendChild(inModal); inModal.focus();
// A dialog open at the sign-in: the tour waits for it.
let opened = null;
const pending = T.afterSignIn().then((v) => { opened = v; });
await sleep(900);
const waiting = { opened, open: T.isOpen() };
const starter = document.createElement('button'); document.body.appendChild(starter);
modal.classList.remove('active'); starter.focus();      // the dialog gives the focus back as it closes
await pending;
const after = { opened, open: T.isOpen(), hidden: root().hidden, focused: document.activeElement === next(),
                html: document.documentElement.classList.contains('wt-open'), watched: watching(document.body) };
// One that opens while it is open (a prompt for a vault's password, say): the tour steps aside and keeps its slide.
root().dispatch('keydown', { key: 'ArrowRight' });
modal.classList.add('active'); inModal.focus(); changed(document.body);
const aside = { open: T.isOpen(), hidden: root().hidden, html: document.documentElement.classList.contains('wt-open'),
                focusInModal: document.activeElement === inModal };
// Focus moving about the page meanwhile is not pulled back into the hidden tour.
const elsewhere = document.createElement('button'); document.body.appendChild(elsewhere); elsewhere.focus();
(document.listeners.focusin || []).forEach((f) => f({ target: elsewhere }));
const leftAlone = document.activeElement === elsewhere;
modal.classList.remove('active'); changed(document.body);
const back = { hidden: root().hidden, html: document.documentElement.classList.contains('wt-open'),
               focused: document.activeElement === next(), at: T.current() };
// Closed while aside (a sign-out under the dialog, say): the focus is left to the dialog.
modal.classList.add('active'); inModal.focus(); changed(document.body);
T.close();
const closedAside = { open: T.isOpen(), focusInModal: document.activeElement === inModal, watched: watching(document.body) };
// Opened from the account menu over a dialog: it waits aside, the focus stays in the dialog.
T.open({ features: {}, first: false });
const replay = { hidden: root().hidden, focusInModal: document.activeElement === inModal };
modal.classList.remove('active'); changed(document.body);
replay.shown = !root().hidden; replay.focused = document.activeElement === next();
out({ waiting, after, aside, leftAlone, back, closedAside, replay, saved: asked.filter((a) => a.startsWith('POST')) });
""")
    assert got["waiting"] == {"opened": None, "open": False}, "it does not open over a dialog"
    assert got["after"] == {"opened": True, "open": True, "hidden": False, "focused": True, "html": True, "watched": 1}
    assert got["aside"] == {"open": True, "hidden": True, "html": False, "focusInModal": True}
    assert got["leftAlone"] is True
    assert got["back"] == {"hidden": False, "html": True, "focused": True, "at": 1}
    assert got["closedAside"] == {"open": False, "focusInModal": True, "watched": 0}
    assert got["replay"] == {"hidden": True, "focusInModal": True, "shown": True, "focused": True}
    assert got["saved"] == [], "stepping aside and a close that is not the person's keep nothing"


def test_a_busy_vault_costs_nobody_the_menus_entry_and_a_late_answer_opens_no_tour():
    got = _node("""
const later = [];
global.askAgainForSession = (name, e, ask) => { later.push([name, e.message, ask]); return true; };
const signOut = () => { screen.classList.remove('active'); changed(screen); };
const signIn = () => { screen.classList.add('active'); changed(screen); };    // the page checks 900 ms later
arrange({}, null, { 'GET /auth/session': new Error('busy') });
signIn();
await sleep(1100);
const first = { open: T.isOpen(), menu: item.hidden, waits: later.map((l) => l.slice(0, 2)) };
later.pop()[2]();                                       // busy once more
await sleep(20);
const second = { menu: item.hidden, waits: later.length };
arrange({});
later.pop()[2]();                                       // answered at last: the first tour is due, and is not opened
await sleep(1500);
const answered = { menu: item.hidden, open: T.isOpen(), waits: later.length };
// The answer of a session that has ended changes nothing.
signOut();
arrange({}, null, { 'GET /auth/session': new Error('busy') });
signIn();
await sleep(1100);
arrange({});
signOut();
later.pop()[2]();
await sleep(20);
out({ first, second, answered, left: { menu: item.hidden } });
""")
    assert got["first"] == {"open": False, "menu": True, "waits": [["tour", "busy"]]}
    assert got["second"] == {"menu": True, "waits": 1}
    assert got["answered"] == {"menu": False, "open": False, "waits": 0}
    assert got["left"] == {"menu": True}


def test_a_check_that_fails_or_is_overtaken_by_a_sign_out_opens_nothing_and_a_sign_out_closes_it():
    got = _node("""
const posts = () => asked.filter((a) => a.startsWith('POST')).length;
const checks = () => asked.filter((a) => a === 'GET /auth/session').length;
const signIn = () => { screen.classList.add('active'); changed(screen); };    // the page checks 900 ms later
const signOut = () => { screen.classList.remove('active'); changed(screen); };
const listening = () => (document.listeners.focusin || []).length;
// No answer about the session, or about the preferences: nothing opens; the menu's item shows for a known session only.
item.hidden = false;
arrange({}, null, { 'GET /auth/session': new Error('down') });
const noSession = { opened: await T.afterSignIn(), open: T.isOpen(), menu: item.hidden };
arrange({}, null, { 'GET /users/me/preferences': new Error('down') });
const noPrefs = { opened: await T.afterSignIn(), open: T.isOpen(), menu: item.hidden };
// Signed out before the answers come in: the check is dropped, and so is the page's own, not yet begun.
arrange({});
signIn();
const early = T.afterSignIn();
signOut();
const beforeAnswers = { opened: await early, open: T.isOpen(), menu: item.hidden };
const counted = checks();
await sleep(1000);
const pagesOwn = { open: T.isOpen(), checks: checks() - counted };
// Signed out while what the deployment offers is being read.
let release;
arrange({}, null, { 'GET /zk-enabled': new Promise((r) => { release = r; }) });
signIn();
const during = T.afterSignIn();
await sleep(20);
signOut();
release({ zero_knowledge_enabled: true });
const whileReading = { opened: await during, open: T.isOpen() };
// Signed out while the tour waits for a dialog of the app: when the dialog closes, nothing opens.
arrange({});
const modal = document.createElement('div'); modal.className = 'modal active'; document.body.appendChild(modal);
signIn();
const waiting = T.afterSignIn();
await sleep(50);
signOut();
modal.classList.remove('active');
const whileWaiting = { opened: await waiting, open: T.isOpen() };
// Signed in, the page opens it; signed out, it closes and keeps nothing, and the menu's item goes.
signIn();
await sleep(1000);
const opened = { open: T.isOpen(), listening: listening(), menu: item.hidden };
const before = posts();
signOut();
const closed = { open: T.isOpen(), root: !!root(), posts: posts() - before, menu: item.hidden, listening: listening(),
                 html: document.documentElement.classList.contains('wt-open') };
// Opened and closed again: one listener while open, none after.
T.open({ features: {}, first: false });
const again = listening();
T.close();
out({ noSession, noPrefs, beforeAnswers, pagesOwn, whileReading, whileWaiting, opened, closed,
      again: [again, listening()] });
""")
    assert got["noSession"] == {"opened": False, "open": False, "menu": True}
    assert got["noPrefs"] == {"opened": False, "open": False, "menu": False}
    assert got["beforeAnswers"] == {"opened": False, "open": False, "menu": True}, "a dropped answer shows no menu item"
    assert got["pagesOwn"] == {"open": False, "checks": 0}, "a sign-out cancels the check the sign-in set off"
    assert got["whileReading"] == {"opened": False, "open": False}
    assert got["whileWaiting"] == {"opened": False, "open": False}
    assert got["opened"] == {"open": True, "listening": 1, "menu": False}
    assert got["closed"] == {"open": False, "root": False, "posts": 0, "menu": True, "listening": 0, "html": False}
    assert got["again"] == [1, 0]


def test_a_close_the_server_did_not_keep_does_not_bring_the_tour_back():
    got = _node("""
const posts = () => asked.filter((a) => a.startsWith('POST')).length;
// The server fails to keep it (a 503): closed all the same, and the browser notes it.
arrange({}, null, { 'POST /users/me/welcome-tour/seen': refused(503) });
await T.afterSignIn();
root().dispatch('keydown', { key: 'Escape' });
await sleep(0);
const failed = { open: T.isOpen(), posts: posts(), notes: notes() };
// Signed in again on the same page, the server still without it: not opened, sent again.
const samePage = { opened: await T.afterSignIn(), open: T.isOpen(), posts: posts() };
// A new page: not opened; sent again, and this time kept, so the note goes.
arrange({});
const T2 = reload();
const nextLoad = { opened: await T2.afterSignIn(), open: T2.isOpen(), posts: posts() };
await sleep(0);
nextLoad.notes = notes();
nextLoad.prefs = state.userPreferences;
out({ failed, samePage, nextLoad });
""")
    assert got["failed"] == {"open": False, "posts": 1, "notes": ["welcome-tour-closed:u-1"]}
    assert got["samePage"] == {"opened": False, "open": False, "posts": 2}
    assert got["nextLoad"] == {"opened": False, "open": False, "posts": 3, "notes": [],
                               "prefs": {"welcome_tour_seen_at": "2026-12-03T09:00:00Z"}}


def test_a_server_with_no_such_route_never_has_it_and_the_tour_stays_closed():
    # The desktop app's web app against an earlier server: the POST is a 404 at every sign-in, and preferences never
    # hold the time.
    got = _node("""
arrange({}, null, { 'POST /users/me/welcome-tour/seen': refused(404) });
await T.afterSignIn();
document.querySelector('.wt-back').click();
await sleep(0);
const opened = [];
for (let i = 0; i < 3; i += 1) { const Tn = reload(); opened.push(await Tn.afterSignIn()); await sleep(0); }
// One that answers, but not with the time (a page of its own at that address): not kept either.
answers['POST /users/me/welcome-tour/seen'] = null;
const Tn = reload();
opened.push(await Tn.afterSignIn());
await sleep(0);
out({ opened, open: window.WelcomeTour.isOpen(), notes: notes(), prefs: state.userPreferences });
""")
    assert got == {"opened": [False, False, False, False], "open": False, "notes": ["welcome-tour-closed:u-1"],
                   "prefs": {}}


def test_a_note_is_dropped_once_the_server_has_the_time_and_one_page_remembers_without_storage():
    got = _node("""
dom_store['welcome-tour-closed:u-1'] = '2026-12-01T10:00:00.000Z';
dom_store['welcome-tour-closed:u-2'] = '2026-12-01T10:00:00.000Z';
arrange({ welcome_tour_seen_at: '2026-12-01T10:00:00Z' });
const seen = await T.afterSignIn();
const left = notes();
// A browser that keeps nothing (a private window): the page itself remembers the close, even when it failed.
localStorage.setItem = () => { throw new Error('no storage'); };
arrange({}, null, { 'POST /users/me/welcome-tour/seen': refused(503) });
global.currentUser = { id: 'u-3', username: 'cy', role: 'user', sftp_enabled: true };
await T.afterSignIn();
root().dispatch('keydown', { key: 'Escape' });
await sleep(0);
out({ seen, left, again: await T.afterSignIn(), open: T.isOpen() });
""")
    assert got == {"seen": False, "left": ["welcome-tour-closed:u-2"], "again": False, "open": False}


def test_escape_on_the_first_tour_keeps_it_seen():
    got = _node("""
arrange({});
await T.afterSignIn();
root().dispatch('keydown', { key: 'Escape' });
await new Promise((r) => setTimeout(r, 0));
out({ open: T.isOpen(), saved: asked.filter((a) => a.startsWith('POST')) });
""")
    assert got == {"open": False, "saved": ["POST /users/me/welcome-tour/seen"]}


_SHARE = {"people": True, "viewOnly": "view", "ends": True,
          "tag": {"name": "Normal", "audience": "users", "viewOnly": "view", "ends": True}}


def test_a_feature_this_deployment_does_not_offer_is_left_out_of_the_words():
    got = _node("""
const words = (f) => T.slides(f).map((s) => s.title + ' | ' + s.text);
const share = %s;
out({ all: words({ zeroKnowledge: true, sftp: true, sharing: true, share, fileLinks: true, uploadLinks: true,
                   passkeys: true, authenticator: true, activity: true,
                   plan: { exempt: true, vaults: 3, vaultLimit: null, storage: 0, stored: 0, storageLimit: null } }),
      none: words({}),
      shareOnly: words({ sharing: true, share: Object.assign({}, share, { viewOnly: null, ends: false }) }),
      ending: words({ sharing: true, share: Object.assign({}, share, { people: false, viewOnly: 'names' }) }),
      authenticator: words({ authenticator: true }), passkeys: words({ passkeys: true }),
      bell: words({ sharing: true, uploadLinks: true }) });
""" % json.dumps(_SHARE))
    every, none = got["all"], got["none"]
    assert len(every) == 6
    assert every[0].endswith("open photos, PDFs, videos and text files in a preview.")
    assert every[1] == ("Upload anything, from anywhere | Drop files onto a vault from any browser. If an upload loses "
                        "its connection, press Resume and it carries on from where it stopped. For big folders, use "
                        "SFTP.")
    assert every[2].startswith("Zero-knowledge vaults | ")
    assert every[3] == ("Share with the right access | Share a file, a folder or a whole vault with the people you "
                        "choose. A share can be view only: they see the files with no Download button. Links can end "
                        "on a date you set, and an upload link collects files from others.")
    assert every[4] == ("Keep your account safe | Under Your account, add a passkey to sign in with, or an "
                        "authenticator app as a second proof that it is you. You get a notice when one is added to "
                        "your account or removed from it.")
    assert every[5] == ("See what happens, know your plan | Activity shows who did what, and when. "
                        "No storage or vault limit applies to your account.")
    # Nothing on: the sharing slide and the one about signing in are left out, and nothing names what is off.
    assert [w.split(" | ")[0] for w in none] == ["Your files, in vaults", "Upload anything, from anywhere",
                                                 "Kept encrypted", "See what happens"]
    joined = " ".join(none)
    for absent in ("SFTP", "desktop app", "Zero-knowledge", "zero-knowledge", "passkey", "upload link", "Activity",
                   "Your plan", "plan", "share", "Share", "authenticator"):
        assert absent not in joined, absent
    assert none[3] == "See what happens | The bell tells you when your account changes."
    assert got["shareOnly"][3] == ("Share with the right access | Share a file, a folder or a whole vault with the "
                                   "people you choose.")
    assert got["ending"][3] == ("Share with the right access | Share a file, a folder or a whole vault with anyone "
                                "internal who has its link. A share can be view only: they see the files' names and "
                                "sizes. A share can end on the day you choose.")
    assert got["authenticator"][3] == ("Keep your account safe | Under Your account, add an authenticator app as a "
                                       "second proof that it is you. You get a notice when one is set up for your "
                                       "account or removed from it.")
    assert got["passkeys"][3] == ("Keep your account safe | Under Your account, add a passkey to sign in with. You get "
                                  "a notice when one is added to your account or removed from it.")
    assert got["bell"][-1] == ("See what happens | The bell tells you when something is shared with you, files arrive "
                               "on an upload link of yours or your account changes.")


def test_what_the_tour_offers_is_read_from_the_deployments_answers():
    got = _node("""
const read = async (extra, user) => {
    arrange({}, null, extra);
    global.currentUser = Object.assign({ id: 'u-1', username: 'ada', role: 'user', sftp_enabled: true }, user || {});
    const f = await T.readFeatures();
    delete f.appName;
    return f;
};
const tag = (t) => Object.assign({ id: 't', name: 'Normal', allowed_audiences: ['users'], allow_view_only: false,
                                   force_view_only: false, view_only_preview: false, allow_custom: false }, t);
const cases = {
    all: await read({}),
    off: await read({ 'GET /zk-enabled': { zero_knowledge_enabled: false }, 'GET /health': { sftp: 'disabled' },
                      'GET /public-link-policy': { enabled: false, tags: [{ targets: ['file'] }] },
                      'GET /receiver-policy': { enabled: false, tags: [{ id: 't' }] },
                      'GET /auth/policy': { methods: { passkeys: false } },
                      'GET /share-policy': { sharing_enabled: false, tags: [] },
                      'GET /users/me/second-factor': { enrolled: false, password_to_type: false } }),
    noAnswers: await read({ 'GET /zk-enabled': new Error('x'), 'GET /health': new Error('x'),
                            'GET /public-link-policy': new Error('x'), 'GET /receiver-policy': new Error('x'),
                            'GET /auth/policy': new Error('x'), 'GET /account/plan': new Error('x'),
                            'GET /share-policy': new Error('x'), 'GET /users/me/second-factor': new Error('x') }),
    sftpOffForTheAccount: (await read({}, { sftp_enabled: false })).sftp,
    linksWithNoTargets: (await read({ 'GET /public-link-policy': { enabled: true, tags: [{ targets: [] }, {}] } })).fileLinks,
    uploadLinksWithNoTag: (await read({ 'GET /receiver-policy': { enabled: true, tags: [] } })).uploadLinks,
    sharingOnNoTag: await read({ 'GET /share-policy': { sharing_enabled: true, tags: [] } }),
    tagWithNoAudience: (await read({ 'GET /share-policy': { sharing_enabled: true, tags: [tag({ allowed_audiences: [] })] } })).share,
    anyoneInternal: (await read({ 'GET /share-policy': { sharing_enabled: true, tags: [
        tag({ name: 'Confidential', allowed_audiences: ['anyone_internal'], force_view_only: true })] } })).share,
    namesFirstTagSecond: (await read({ 'GET /share-policy': { sharing_enabled: true, tags: [
        tag({ name: 'Internal', allowed_audiences: ['departments'], allow_custom: true }),
        tag({ name: 'People', allowed_audiences: ['users'], allow_view_only: true, view_only_preview: true })] } })).share,
    enrolledWithoutPassword: (await read({ 'GET /users/me/second-factor': { enrolled: true, password_to_type: false } })).authenticator,
    admin: (await read({}, { role: 'admin' })).activity,
    findMe: [(await read({ 'GET /account/privacy': { directory_discovery: 'exact_username',
                                                      in_force: { findable_by: 'contacts' } } })).findMe,
             (await read({ 'GET /account/privacy': { directory_discovery: 'exact_username',
                                                      in_force: { findable_by: 'anyone' } } })).findMe,
             (await read({ 'GET /account/privacy': { directory_discovery: 'exact_username',
                                                      in_force: { findable_by: 'nobody' } } })).findMe,
             (await read({ 'GET /account/privacy': { directory_discovery: 'prefix',
                                                      in_force: { findable_by: 'anyone' } } })).findMe,
             (await read({ 'GET /account/privacy': { directory_discovery: 'exact_username' } })).findMe],
    counted: (await read({ 'GET /account/plan': { limits: { vaults: 3, storage_bytes: 2 * 1024 ** 3 }, exempt: false,
        use: { vaults: 1, storage_bytes: 0, stored_bytes: 1024 }, stored_bytes_counted: true } })).plan.counted,
};
out(cases);
""")
    assert got["all"] == {
        "zeroKnowledge": True, "sftp": True, "sharing": True, "fileLinks": True, "uploadLinks": True, "passkeys": True,
        "authenticator": True, "activity": False,
        "share": {"people": True, "viewOnly": "view", "ends": True,
                  "tag": {"name": "Normal", "audience": "users", "viewOnly": "view", "ends": True}},
        "plan": {"exempt": False, "vaults": 2, "vaultLimit": 10, "storage": 4 * 1024 ** 3, "stored": 5860,
                 "storageLimit": 50 * 1024 ** 3, "counted": False, "storedLimit": None}, "findMe": None}
    off = {"zeroKnowledge": False, "sftp": False, "sharing": False, "share": None, "fileLinks": False,
           "uploadLinks": False, "passkeys": False, "authenticator": False, "activity": False, "findMe": None}
    assert got["off"] == dict(off, plan=got["all"]["plan"])
    assert got["noAnswers"] == dict(off, plan=None), "an answer that does not come counts as off"
    assert got["counted"] is True, "the plan says when what the vaults store counts toward the limit"
    assert got["findMe"] == [{"by": "contacts"}, {"by": "anyone"}, {"by": "nobody"}, None, None], \
        "said only where people are found by exact username, and only what the answer says"
    assert got["sftpOffForTheAccount"] is False and got["linksWithNoTargets"] is False
    assert got["uploadLinksWithNoTag"] is False
    assert got["sharingOnNoTag"]["sharing"] is True and got["sharingOnNoTag"]["share"] is None, \
        "shared with, but making no share: on no tag's list"
    assert got["tagWithNoAudience"] is None
    assert got["anyoneInternal"] == {"people": False, "viewOnly": "names", "ends": False,
                                     "tag": {"name": "Confidential", "audience": "anyone_internal",
                                             "viewOnly": "names", "ends": False}}
    assert got["namesFirstTagSecond"] == {"people": True, "viewOnly": "view", "ends": True,
                                          "tag": {"name": "People", "audience": "users", "viewOnly": "view",
                                                  "ends": False}}
    assert got["enrolledWithoutPassword"] is True and got["admin"] is True


def test_the_plan_is_said_as_it_is():
    got = _node("""
const say = (p) => T.planSentence(p);
out([say({ exempt: false, vaults: 1, vaultLimit: 1, storage: 512, stored: 0, storageLimit: null }),
     say({ exempt: false, vaults: 4, vaultLimit: null, storage: 1536 * 1024 ** 2, stored: 0,
           storageLimit: 20 * 1024 ** 3 }),
     say({ exempt: false, vaults: 3, vaultLimit: 50, storage: 30 * 1024 ** 3, stored: 5860,
           storageLimit: 50 * 1024 ** 3 }),
     say({ exempt: false, vaults: 0, vaultLimit: 5, storage: 0, stored: null, storageLimit: 1024 ** 3 }),
     say(null),
     say({ exempt: false, vaults: 2, vaultLimit: 3, storage: 256 * 1024 ** 2, stored: 1024 ** 3,
           storageLimit: 2 * 1024 ** 3, counted: true })]);
""")
    # The storage limit counts the space set aside for the vaults (their sizes): said as that, never as used, with
    # what they store beside it (a new account's three empty 10 GB vaults are not "30 GB used").
    assert got == ["Your plan: 1 of 1 vault, with no storage limit.",
                   "Your plan: 1.5 GB of 20 GB set aside for your vaults (0 B stored in them), with no limit on vaults.",
                   "Your plan: 3 of 50 vaults, and 30 GB of 50 GB set aside for your vaults (5.7 KB stored in them).",
                   "Your plan: 0 of 5 vaults, and 0 B of 1 GB set aside for your vaults.", "",
                   # Where what the vaults store counts too, the larger is what is used, as My plan says it.
                   "Your plan: 2 of 3 vaults, and 1 GB of 2 GB used by your vaults."]


HELD = "You make vaults here with no storage or vault limit, but what your vaults store is held to your storage limit"


def test_an_administrator_whose_uploads_are_held_to_a_limit_is_told_it_as_my_plan_tells_it():
    """GET /account/plan's stored_bytes_limit: on the administration of an on-demand deployment an administrator
    makes vaults with no storage or vault limit, but with stored bytes counted what their vaults store is held to
    their storage limit. The last slide says that limit and what is stored of it, as My plan draws the same answer
    ("300 MB of 2 GB", tests/test_account_pages.py). With the key null, absent or not a size, it reads as before."""
    got = _node("""
const GB = 1024 ** 3, MB = 1024 ** 2;
const told = { exempt: true, stored_bytes_counted: true, stored_bytes_limit: 2 * GB,
               limits: { storage_bytes: null, vaults: null, file_size_bytes: 100 * MB },
               use: { storage_bytes: GB, vaults: 1, stored_bytes: 300 * MB } };
const read = async (answer) => {
    arrange({}, null, { 'GET /account/plan': answer });
    return (await T.readFeatures()).plan;
};
const say = async (answer) => T.planSentence(await read(answer));
const like = (over) => Object.assign({}, told, over);
const absent = like({});
delete absent.stored_bytes_limit;
const plan = await read(told);
const person = { exempt: false, stored_bytes_counted: true, limits: { storage_bytes: 2 * GB, vaults: 3 },
                 use: { storage_bytes: 256 * MB, vaults: 2, stored_bytes: GB } };
out({ plan, said: T.planSentence(plan), slide: T.slides({ plan }).slice(-1)[0].text,
      unknown: await say(like({ use: { storage_bytes: GB, vaults: 1, stored_bytes: null } })),
      none: await say(like({ stored_bytes_limit: null })), absent: await say(absent),
      notASize: [await say(like({ stored_bytes_limit: '2 GB' })), await say(like({ stored_bytes_limit: -1 }))],
      person: [await say(Object.assign({ stored_bytes_limit: 2 * GB }, person)), await say(person)] });
""")
    assert got["plan"]["storedLimit"] == 2 * 1024 ** 3 and got["plan"]["exempt"] is True
    assert got["said"] == HELD + ": 300 MB of 2 GB."
    assert got["slide"] == "The bell tells you when your account changes. " + HELD + ": 300 MB of 2 GB."
    assert got["unknown"] == HELD + " of 2 GB."
    no_limit = "No storage or vault limit applies to your account."
    assert got["none"] == no_limit and got["absent"] == no_limit, "no such limit told: as before"
    assert got["notASize"] == [no_limit, no_limit]
    assert got["person"] == ["Your plan: 2 of 3 vaults, and 1 GB of 2 GB used by your vaults."] * 2, \
        "a person held to the limits answered reads them as before"


def test_the_sharing_slide_names_the_switch_where_people_are_found_by_exact_username():
    got = _node("""
const share = { people: true, viewOnly: null, ends: false, tag: { name: 'Normal', audience: 'users' } };
const text = (findMe) => T.slides({ sharing: true, share, findMe }).find((s) => s.key === 'share').text;
out({ contacts: text({ by: 'contacts' }), anyone: text({ by: 'anyone' }), nobody: text({ by: 'nobody' }),
      prefix: text(null) });
""")
    base = "Share a file, a folder or a whole vault with the people you choose."
    assert got["prefix"] == base
    assert got["contacts"] == (base + " Only your contacts can find you for now: to let anyone who knows your exact "
                               "username find you, turn on \"Let people find me by my exact username\" under Who can "
                               "find me in the account menu.")
    assert got["nobody"] == (base + " Nobody can find you for now, your contacts included: under Who can find me in "
                             "the account menu, turn off \"Hide me from my contacts too\", and turn on \"Let people "
                             "find me by my exact username\" to let anyone who knows it find you.")
    assert got["anyone"] == (base + " Anyone who knows your exact username can find you; change that under Who can "
                             "find me in the account menu.")


# --------------------------------------------------------------------------- the previews: the app as it is here

def test_each_preview_draws_only_what_this_deployment_offers():
    got = _node("""
const draw = (f, key) => { const s = T.slides(f).find((x) => x.key === key); return s ? s.preview(f).textContent : null; };
const all = { zeroKnowledge: true, sftp: true, sharing: true, fileLinks: true, uploadLinks: true, passkeys: true,
              authenticator: true, activity: true, share: %s,
              plan: { exempt: false, vaults: 2, vaultLimit: 10, storage: 4 * 1024 ** 3, stored: 5860,
                      storageLimit: 50 * 1024 ** 3 } };
const share = (tag) => Object.assign({}, all, { share: { people: tag.audience !== 'anyone_internal',
                                                         viewOnly: tag.viewOnly, ends: tag.ends, tag } });
out({
    upload: draw(all, 'upload'),
    zk: draw(all, 'zero-knowledge'),
    encrypted: draw({}, 'encrypted'),
    shareUsers: draw(all, 'share'),
    shareAnyone: draw(share({ name: 'Confidential', audience: 'anyone_internal', viewOnly: 'names', ends: false }), 'share'),
    shareDepts: draw(share({ name: 'Internal', audience: 'departments', viewOnly: null, ends: false }), 'share'),
    signInBoth: draw(all, 'sign-in'),
    signInApp: draw({ authenticator: true }, 'sign-in'),
    signInKeys: draw({ passkeys: true }, 'sign-in'),
    adminAll: draw(all, 'activity'),
    adminNone: draw({ activity: true }, 'activity'),
    bellAll: draw(Object.assign({}, all, { activity: false }), 'activity'),
    bellNone: draw({}, 'activity'),
    bellApp: draw({ authenticator: true }, 'activity'),
});
""" % json.dumps(_SHARE))
    has = lambda key, *words: [w for w in words if w not in got[key]]    # noqa: E731
    lacks = lambda key, *words: [w for w in words if w in got[key]]      # noqa: E731
    # Uploads: the tray's own words; a failed upload says why and offers Resume (it does not resume by itself).
    away = "The vault could not be reached."
    assert f"const VAULT_NOT_REACHED = '{away} Resume" in (ROOT / "static/js/app.js").read_text(encoding="utf-8")
    assert not has("upload", "Drop files here to upload", 'or click "Upload File" button', "Uploads · 1 active",
                   away, "Uploading · 64% · 1.9 GB", "Done · 100% · 1.2 MB")
    assert not lacks("upload", "Connection lost", "resuming")
    # The vault cards count files and members (no size), and the prompt is the app's, with its buttons.
    assert not has("zk", "Zero-knowledge", "•• files", "•• members", "Unlock encryption key",
                   "Enter your encryption passphrase to unlock zero-knowledge vaults.", "Cancel", "Confirm")
    assert not has("encrypted", "Standard", "56 files", "3 members", 'Unlock "Contracts"',
                   "This vault is password-protected. Enter its password to unlock it.")
    assert not lacks("encrypted", "Zero-knowledge", "15 minutes", " MB", " GB")
    assert not lacks("zk", "15 minutes", " MB", " GB")
    # The share dialog follows its tag.
    assert not has("shareUsers", "Classification tag", "Normal", "Who can claim this", "Specific users", "Recipients",
                   "maria", "View only (recipients can view files in the browser, with no Download button)",
                   "Expires after (days, optional)", "Close", "Create share")
    assert not lacks("shareUsers", "Selected people")
    assert not has("shareAnyone", "Confidential", "Anyone internal with the link",
                   "View only (recipients see names and sizes; they cannot open or download)")
    assert not lacks("shareAnyone", "Recipient", "maria", "Expires")
    assert not has("shareDepts", "Internal", "Departments", "Recipient departments", "Finance")
    assert not lacks("shareDepts", "Recipients", "View only", "Expires")
    # Your account says of the second factor what the app says, and the notice is the bell's.
    assert not has("signInBoth", "Two-factor authentication is on (authenticator app and 2 passkeys). 8 recovery codes "
                   "remaining.", "Regenerate recovery codes", "Passkeys", "synced across devices", "Notifications",
                   "A passkey was added to your account")
    assert not lacks("signInBoth", "Changed 3 months ago", "Change password")
    assert not has("signInApp", "Two-factor authentication is on (authenticator app). 8 recovery codes remaining.",
                   "An authenticator app was set up for your account")
    assert not lacks("signInApp", "Passkey", "passkey", "This laptop", "synced across devices")
    assert not has("signInKeys", "Two-factor authentication is on (passkey).", "A passkey was added to your account")
    assert not lacks("signInKeys", "Regenerate", "authenticator")
    # Activity names events as the audit log does, only those that can happen here; the plan is in the words alone.
    assert not has("adminAll", "Activity", "24 h", "File uploaded", "SFTP", "Share created", "Sign-in failed",
                   "Signed in", "Passkey added")
    assert not lacks("adminAll", "Storage", " GB", "Budget 2027.xlsx", "Q4 plans")
    assert not has("adminNone", "File uploaded", "Web", "Sign-in failed")
    assert not lacks("adminNone", "Share created", "Passkey added", "SFTP")
    assert not has("bellAll", "Mark all read", "nikos shared a folder with you", "Open 'Shared with me' to view it.",
                   "Files received on Contracts intake", "A passkey was added to your account")
    assert not lacks("bellAll", "Storage", " GB", "added you to")
    assert not lacks("bellNone", "shared", "Files received", "passkey", "authenticator")
    assert not has("bellNone", "Your account was unlocked", "An administrator unlocked your account.")
    assert not has("bellApp", "An authenticator app was set up for your account")


def _source(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


# Each line a preview quotes, and the file of the app that says it: a change there shows up here.
_QUOTED = {
    "static/index.html": ("Drop files here to upload", 'or click "Upload File" button', "Upload File",
                          "Find in this folder", "Classification tag", "Who can claim this", "Recipient departments",
                          "Expires after (days, optional)", "Create share", "Mark all read", "24 h", "7 d", "30 d",
                          "Two-factor authentication", "Passkeys", "Your account"),
    "static/js/app.js": ("Uploads · ${active} active", "|| this._statusLabel(it.status);",
                         "${label} · ${pct}% · ${size}", "uploading: 'Uploading'", "done: 'Done'",
                         "add('resume', 'play', 'Resume')",
                         "Unlock encryption key", "Enter your encryption passphrase to unlock zero-knowledge vaults.",
                         "This vault is password-protected. Enter its password to unlock it.", "`Unlock \"${vault.name}\"`",
                         "'Anyone internal with the link'", "'Specific users'", "'Departments'",
                         "View only (recipients can view files in the browser, with no Download button)",
                         "View only (recipients see names and sizes; they cannot open or download)",
                         "'Two-factor authentication is on (' + kinds + '). '", "' recovery code'",
                         "'authenticator app and ' + passkeys", "'Two-factor authentication is on (passkey).'",
                         "'Regenerate recovery codes'", "'Turn off'", "'synced across devices'", "'on one device'",
                         "'never used'", "iconSvg('folder', 'icon-sm')", "iconSvg('users', 'icon-sm')"),
    "app/api/api_server.py": ('"A passkey was added to your account"', 'f"You added {named} to your account."',
                              '"An authenticator app was set up for your account"',
                              '"You set up an authenticator app for your account."',
                              'title="Your account was unlocked"', '"An administrator unlocked your account."',
                              'f"{current_user.username} shared a {tt} with you"',
                              "\"Open 'Shared with me' to view it.\"", 'f"Files received on {label}"',
                              'f"A file arrived on {label}. Open its vault to see everything received."'),
    "app/core/audit_catalog.py": ('"File uploaded"', '"Share created"', '"Sign-in failed"', '"Signed in"',
                                  '"Passkey added"'),
}


def test_what_the_previews_quote_is_what_the_app_says():
    missing = [(path, line) for path, lines in _QUOTED.items() for line in lines if line not in _source(path)]
    assert not missing, missing
