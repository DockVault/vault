"""The organisation's sign-in by itself, in a browser (static/js/quiet-sign-in.js): the vault opened again signs the
person in with nothing pressed, and each thing that keeps it from doing so.

The provider and the server's part are stood in for, as in tests/test_ui_sso_sign_in.py (the server's side is
tests/test_sso_quiet_sign_in.py; the page's rules over days are tests/test_quiet_sign_in_page.py): what is proved here is
the whole page, its storage, its tabs and its history, against the running vault for everything else."""
import base64
import hashlib
import json
import re

import pytest
from playwright.sync_api import Page, expect

from _account_window import open_account
from _ui_hand_over import replaced
from conftest import page_sign_in
from test_ui_sso_sign_in import OTHER, PROVIDER, Stand, _login, _no_route_outlives_its_test, fresh_user, kept_in  # noqa: F401

pytestmark = pytest.mark.ui

NAME = "Company sign-in"


class Company(Stand):
    """``Stand``, and what the browser's own try asks: the note, its start, and the provider that shows nothing.
    ``knows``: whether the person is signed in there. ``up``: whether it can be reached. ``answers``: whether it does."""

    def __init__(self, page: Page, base_url: str, user, **more):
        super().__init__(page, base_url, **more)
        self.user, self.knows, self.up, self.offers, self.notes, self.tries, self.redeemed = user, True, True, True, 0, [], []
        self.answers = True
        self.finish_answer = self.session
        self.watch(page.context)

    def watch(self, context):
        """In every tab of the browser."""
        context.route("**/auth/session", self._session_known)
        context.route("**/auth/sso/quiet", self._note)
        context.route(re.compile(r".*/auth/sso/[0-9a-f-]{36}/quiet$"), self._start)
        context.route("**/__provider/quiet*", self._provider)
        context.route("**/auth/sso/quiet/finish", self._finish)

    def session(self, page=None):
        """A session as one through the provider: its marker names it."""
        body = page_sign_in(page or self.page, self.user)
        kind, claims, sid = body["session"].split(".")
        held = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))
        held["idp"] = PROVIDER
        claims = base64.urlsafe_b64encode(json.dumps(held).encode()).decode().rstrip("=")
        return 200, {**body, "session": f"{kind}.{claims}.{sid}"}

    def _session_known(self, route):
        """The vault's own answer, and what it says where the session came through a provider with the switch on."""
        try:
            response = route.fetch()
        except Exception:  # noqa: BLE001 -- the page went meanwhile
            return
        if response.status != 200:
            route.fulfill(response=response)
            return
        claims = route.request.frame.page.evaluate("() => { const c = _tokenClaims(authToken); return c && c.idp; }")
        route.fulfill(response=response, json={**response.json(), **({"quiet_sign_in": True} if self.offers and claims else {})})

    def _note(self, route):
        self.notes += 1
        route.fulfill(status=200, json={"provider": PROVIDER, "label": NAME, "note": f"note-{self.notes}"}
                      if self.offers else {"provider": None})

    def _start(self, route):
        self.tries.append(route.request.post_data_json)
        route.fulfill(status=200, json={"authorization_url": f"{self.base}/__provider/quiet?x=1", "expires_in": 600})

    def _provider(self, route):
        if not self.up:
            route.abort("connectionrefused")
            return
        if not self.answers:
            return
        back = "sso=code-quiet" if self.knows else "sso-quiet=no"
        route.fulfill(status=200, content_type="text/html",
                      body=f"<!doctype html><title>provider</title><script>location.replace('{self.base}/#{back}')</script>")

    def _finish(self, route):
        self.redeemed.append(route.request.post_data_json)
        status, body = self.session(route.request.frame.page)
        route.fulfill(status=status, json=body)


def _kept(page: Page, key="dv_quiet_note"):
    return page.evaluate("(key) => localStorage.getItem(key)", key)


def _press(page: Page):
    """Sign in through the provider, with a press, and wait until the browser keeps its note."""
    page.goto("/")
    page.locator(f"#sso-sign-in .sso-sign-in-btn[data-provider='{PROVIDER}']").click(timeout=15000)
    _in(page)
    page.wait_for_function("() => localStorage.getItem('dv_quiet_note')", timeout=10000)


def _in(page: Page):
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=20000)


def _sign_in_page(page: Page):
    """The sign-in page, with its scripts at work: the form is drawn before they are."""
    expect(page.locator("#login-form")).to_be_visible(timeout=20000)
    page.wait_for_function("() => document.readyState === 'complete' && !location.hash", timeout=20000)
    expect(page.locator("#dashboard-screen")).to_be_hidden()


def _the_next_day(page: Page):
    """The session ran out with no page open: its cookie and what the page kept of it are gone, and nobody pressed."""
    page.context.clear_cookies()
    page.evaluate("""() => {
        const kept = JSON.parse(localStorage.getItem('dv_quiet_try') || 'null');
        ['authToken', 'currentUser'].forEach((k) => localStorage.removeItem(k));
        if (kept) localStorage.setItem('dv_quiet_try', JSON.stringify({ ...kept, at: kept.at - 24 * 3600 * 1000 }));
    }""")


def _a_new_tab(page: Page):
    """The browser opened again, at the vault."""
    context = page.context
    page.goto("about:blank")
    tab = context.new_page()
    tab.goto("/")
    return tab


@pytest.fixture
def company(page: Page, base_url, fresh_user):  # noqa: F811
    stand = Company(page, base_url, fresh_user)
    # The buttons in every tab, not only in the first.
    def policy(route):
        response = route.fetch()
        body = response.json()
        body.setdefault("methods", {})["providers"] = [{"id": PROVIDER, "label": NAME, "kind": "oidc", "icon": "microsoft", "order": 1},
                                                       {"id": OTHER, "label": "Contractors", "kind": "oidc", "icon": "generic", "order": 2}]
        route.fulfill(response=response, json=body)
    page.context.route("**/auth/policy", policy)
    yield stand
    page.context.unroute_all(behavior="ignoreErrors")


# --------------------------------------------------------------------------- the ordinary morning

def test_the_vault_opened_the_next_day_signs_the_person_in_with_nothing_pressed(page: Page, company):
    errors = []
    _press(page)
    told = page.locator(".toast", has_text="automatically when you open the vault")
    expect(told).to_be_visible(timeout=10000)
    expect(told).to_contain_text(NAME)
    assert company.tries == [] and len(company.starts) == 1
    _the_next_day(page)
    tab = _a_new_tab(page)
    tab.on("pageerror", kept_in(errors))
    _in(tab)
    (sent,), (redeemed,) = company.tries, company.redeemed
    assert set(sent) == {"verifier_hash", "note"} and sent["note"] == "note-1"
    assert redeemed["code"] == "code-quiet" and hashlib.sha256(redeemed["verifier"].encode()).hexdigest() == sent["verifier_hash"]
    expect(tab).to_have_url(re.compile("^[^#]*$"))
    assert len(company.starts) == 1                                              # no press
    tab.wait_for_function("() => (localStorage.getItem('dv_quiet_note') || '').includes('note-2')", timeout=10000)
    expect(tab.locator(".toast", has_text="automatically when you open the vault")).to_have_count(0)     # said once
    # Back does not go round by the provider again.
    tab.go_back()
    tab.wait_for_timeout(1000)
    assert len(company.tries) == 1 and errors == [], errors


def test_the_page_that_leaves_shows_where_it_goes_and_never_the_forms(page: Page, company):
    _press(page)
    _the_next_day(page)
    page.goto("about:blank")
    tab = page.context.new_page()
    tab.add_init_script("""
        window.__forms = [];
        const look = () => {
            const form = document.getElementById('login-form');
            if (form && form.getClientRects().length && document.getElementById('login-screen').getClientRects().length) {
                sessionStorage.setItem('__forms', location.href);
            }
            requestAnimationFrame(look);
        };
        requestAnimationFrame(look);
    """)
    tab.goto("/")
    _in(tab)
    assert tab.evaluate("() => sessionStorage.getItem('__forms')") is None


# --------------------------------------------------------------------------- "Sign out"

def test_sign_out_with_the_network_off_ends_it_at_the_press(page: Page, company):
    """The page forgets by itself: nothing has to arrive anywhere. The vault opened again waits for a press."""
    _press(page)
    page.context.set_offline(True)
    page.click("#profile-btn")
    page.click("#dropdown-logout-btn")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    assert _kept(page) is None
    page.context.set_offline(False)
    page.context.clear_cookies()
    tab = page.context.new_page()
    tab.goto("/")
    _sign_in_page(tab)
    tab.wait_for_timeout(1500)
    assert company.tries == []


def test_sign_out_asks_for_a_press_from_then_on(page: Page, company):
    _press(page)
    with replaced(page):                    # the new page is there: a reload before it would be crossed by its load
        page.click("#profile-btn")
        page.click("#dropdown-logout-btn")
    _sign_in_page(page)
    expect(page.locator(f".sso-sign-in-btn[data-provider='{PROVIDER}']")).to_have_text(NAME, timeout=15000)
    page.reload()
    _sign_in_page(page)
    tab = _a_new_tab(page)
    _sign_in_page(tab)
    tab.wait_for_timeout(1500)
    assert company.tries == [] and _kept(tab) is None


def test_a_tab_that_stood_at_the_provider_signs_nobody_in_once_the_person_signed_out(page: Page, company):
    """The tab shows the browser's own error page, for a provider that was down. The person signs in in another tab, works
    and signs out. Whoever loads that first tab again brings a provider's yes, and sees the sign-in page."""
    _press(page)
    _the_next_day(page)
    company.up = False
    left = page.context.new_page()
    with left.expect_event("requestfailed", predicate=lambda r: "/__provider/quiet" in r.url, timeout=20000):
        left.goto("/")
    left.wait_for_timeout(500)
    if left.url.startswith(company.base) and "/__provider/" not in left.url:
        left.goto("about:blank")            # WebKit as it is tested has no error page: the vault's page would stay
    company.up = True
    page.goto("/")
    _sign_in_page(page)
    _press_again(page)
    page.click("#profile-btn")
    page.click("#dropdown-logout-btn")
    _sign_in_page(page)
    left.goto(company.base + "/__provider/quiet?x=1")
    _sign_in_page(left)
    left.wait_for_timeout(1500)
    expect(left.locator("#dashboard-screen")).to_be_hidden()
    expect(left.locator(".toast")).to_have_count(0)
    expect(left.locator("#login-error")).to_be_hidden()
    assert company.redeemed == [] and len(company.tries) == 1


@pytest.mark.parametrize("address, made", [("/?invite=" + "a" * 43, "_inviteAccepted"), ("/#reset=" + "a" * 43, "_resetDone")])
def test_whoever_makes_an_account_or_sets_a_password_here_comes_to_the_sign_in_page(page: Page, company, address, made):
    """The browser still holds the note of the person before them, who did not sign out."""
    _press(page)
    _the_next_day(page)
    page.goto("about:blank")
    tab = page.context.new_page()
    tab.goto(address)
    tab.wait_for_function(f"() => document.readyState === 'complete' && typeof {made} === 'function'", timeout=20000)
    tab.wait_for_timeout(1000)
    assert _kept(tab)
    with tab.expect_navigation(timeout=20000):
        tab.evaluate(f"() => {{ {made}('newcomer'); }}")
    _sign_in_page(tab)
    tab.wait_for_timeout(1500)
    expect(tab.locator("#dashboard-screen")).to_be_hidden()
    assert company.tries == [] and _kept(tab) is None


# --------------------------------------------------------------------------- a page that ended stays ended

def test_a_page_whose_session_ran_out_waits_for_continue_through_a_reload(page: Page, company):
    """The person was there, and the vault closed in front of them: it opens again when somebody presses, not when
    somebody else reloads the page."""
    _press(page)
    page.evaluate("() => { logout(undefined, SIGNED_OUT_REASONS.ran_out); }")
    _sign_in_page(page)
    button = page.locator(f".sso-sign-in-btn[data-provider='{PROVIDER}']")
    expect(button).to_have_text(f"Continue with {NAME}", timeout=15000)
    expect(page.locator(f".sso-sign-in-btn[data-provider='{OTHER}']")).to_have_text("Contractors")
    for _ in range(2):
        page.reload()
        _sign_in_page(page)
        expect(button).to_have_text(f"Continue with {NAME}", timeout=15000)
    page.wait_for_timeout(1000)
    assert company.tries == [] and len(company.starts) == 1
    button.click()
    _in(page)
    assert len(company.starts) == 2 and company.tries == []                       # an ordinary sign-in, with a press


@pytest.mark.parametrize("ends", ["ran_out", "not_reached", "ended"])
def test_whoever_reloads_a_page_that_ended_is_not_signed_in_as_the_person_before(page: Page, company, ends):
    """The provider still knows that person and would let them in at once, with nothing pressed. Mutation: what the tab
    keeps of the end emptied at the reload with what belongs to the sign-in (static/js/tab-store.js): caught."""
    _press(page)
    page.evaluate("(code) => { logout(undefined, SIGNED_OUT_REASONS[code]); }", ends)
    _sign_in_page(page)
    for _ in range(3):
        page.reload()
        page.wait_for_timeout(2500)                     # a try takes less: to the provider, and back with its yes
        assert company.tries == [] and company.redeemed == [], "the page asked the provider by itself"
        _sign_in_page(page)
    assert _kept(page), "there was a note to try with"
    page.locator(f".sso-sign-in-btn[data-provider='{PROVIDER}']").click()
    _in(page)
    assert len(company.starts) == 2 and company.tries == []


# --------------------------------------------------------------------------- the provider

def test_a_no_of_the_provider_shows_the_sign_in_page_without_a_word_once(page: Page, company):
    errors = []
    _press(page)
    _the_next_day(page)
    company.knows = False
    tab = _a_new_tab(page)
    tab.on("pageerror", kept_in(errors))
    _sign_in_page(tab)
    expect(tab.locator("#login-error")).to_be_hidden()
    expect(tab.locator(".toast")).to_have_count(0)
    expect(tab.locator(f".sso-sign-in-btn[data-provider='{PROVIDER}']")).to_be_enabled(timeout=15000)
    expect(tab).to_have_url(re.compile("^[^#]*$"))
    assert len(company.tries) == 1 and company.redeemed == []
    for _ in range(3):
        tab.reload()
        _sign_in_page(tab)
    tab.wait_for_timeout(1000)
    assert len(company.tries) == 1 and errors == [], errors


def test_a_provider_that_cannot_be_reached_costs_one_try(page: Page, company):
    """The browser's own error page stands there once. The vault opened again shows its sign-in page, in this tab and in
    another, and the button does what it always did."""
    _press(page)
    _the_next_day(page)
    company.up = False
    page.goto("about:blank")
    tab = page.context.new_page()
    with tab.expect_event("requestfailed", predicate=lambda r: "/__provider/quiet" in r.url, timeout=20000):
        tab.goto("/")
    tab.wait_for_timeout(500)
    assert len(company.tries) == 1
    # Later that day: what keeps the browser from a second try is that the first did not come back, not the time.
    page.goto("/health")
    page.evaluate("() => { const t = JSON.parse(localStorage.getItem('dv_quiet_try')); t.at -= 6 * 3600 * 1000;"
                  " localStorage.setItem('dv_quiet_try', JSON.stringify(t)); }")
    company.up = True
    tab.goto("/")
    _sign_in_page(tab)
    other = page.context.new_page()
    other.goto("/")
    _sign_in_page(other)
    other.wait_for_timeout(1000)
    assert len(company.tries) == 1


def test_a_provider_that_does_not_answer_leaves_the_page_with_its_form(page: Page, company):
    """The browser waits for it as long as it likes, minutes perhaps. The page says where it goes, and after ten seconds it
    is the sign-in page again, with everything on it at work."""
    _press(page)
    _the_next_day(page)
    company.answers = False
    page.goto("about:blank")
    page.goto("/", wait_until="commit")
    expect(page.locator("html[data-sign-in-hold]")).to_have_count(1)
    expect(page.locator("#login-form")).to_be_hidden()
    expect(page.locator("#login-form")).to_be_visible(timeout=20000)
    expect(page.locator("html[data-sign-in-hold]")).to_have_count(0)
    company.answers = True
    _press_again(page)
    assert len(company.tries) == 1 and len(company.starts) == 2


# --------------------------------------------------------------------------- tabs, links and history

def test_five_tabs_opened_at_once_make_one_try_and_all_come_in(page: Page, company):
    _press(page)
    _the_next_day(page)
    context = page.context
    page.goto("about:blank")
    tabs = [context.new_page() for _ in range(5)]
    for tab in tabs:
        tab.evaluate("(to) => { location.href = to; }", company.base + "/")
    for tab in tabs:
        tab.wait_for_url(re.compile(re.escape(company.base) + ".*"), timeout=20000)
        _in(tab)
    assert len(company.tries) == 1 and len(company.redeemed) == 1


@pytest.mark.parametrize("address", ["/?sso=" + OTHER, "/#sso-error=no_account", "/#reset=" + "a" * 43, "/?invite=" + "a" * 43,
                                     "/?room_invitation=" + "a" * 43],
                         # A name of its own for each: OTHER is made anew in every run, and a test keeps its name.
                         ids=["another provider", "a refusal", "a new password", "an invitation", "a room's invitation"])
def test_a_link_that_brings_its_own_business_makes_no_try(page: Page, company, address):
    _press(page)
    _the_next_day(page)
    page.goto("about:blank")
    tab = page.context.new_page()
    tab.goto(address)
    tab.wait_for_timeout(3000)
    assert company.tries == []


def test_a_page_brought_back_by_back_makes_no_try(page: Page, company):
    _press(page)
    _the_next_day(page)
    page.goto("about:blank")
    tab = page.context.new_page()
    tab.goto("/health")
    company.knows = False
    tab.goto("/")
    _sign_in_page(tab)
    assert len(company.tries) == 1
    # Another day, with a note again: Back to the vault from another page is not somebody opening it.
    tab.evaluate("(note) => { localStorage.setItem('dv_quiet_note', note); localStorage.removeItem('dv_quiet_try'); }",
                 json.dumps({"provider": PROVIDER, "label": NAME, "note": "n", "of": "x"}))
    tab.goto("/health")
    tab.go_back()
    _sign_in_page(tab)
    tab.wait_for_timeout(1500)
    assert len(company.tries) == 1


# --------------------------------------------------------------------------- a computer people share

def _the_provider_is_linked(page: Page, by_itself=True):
    page.context.route("**/users/me/identities", lambda route: route.fulfill(status=200, json={
        "providers": [{"id": PROVIDER, "label": NAME, "linked": True}],
        "identities": [{"id": PROVIDER, "provider_id": PROVIDER, "provider": NAME, "display_email": "ana@contoso.example",
                        "linked_at": "2026-12-01T08:00:00", "last_login_at": None, "can_unlink": False,
                        "signs_in_by_itself": by_itself}]}))


def test_not_on_this_computer_is_one_tick_in_your_account_and_holds(page: Page, company):
    _the_provider_is_linked(page)
    _press(page)
    open_account(page, "sign-in")
    tick = page.locator("#us-not-by-itself")
    expect(tick).not_to_be_checked(timeout=10000)
    expect(page.locator("#us-not-by-itself-hint")).to_contain_text("Tick this if other people use this computer")
    tick.check()
    assert _kept(page) is None
    # It holds for the next sign-ins, though a refusal cleared what the page keeps.
    page.evaluate("() => localStorage.clear()")
    page.reload()
    _sign_in_page(page)
    _press_again(page)
    page.wait_for_timeout(1500)
    assert _kept(page) is None
    open_account(page, "sign-in")
    expect(tick).to_be_checked(timeout=10000)
    page.evaluate("() => ['authToken', 'currentUser'].forEach((k) => localStorage.removeItem(k))")
    tab = _a_new_tab(page)
    _sign_in_page(tab)
    tab.wait_for_timeout(1000)
    assert company.tries == []


def _press_again(page: Page):
    page.locator(f"#sso-sign-in .sso-sign-in-btn[data-provider='{PROVIDER}']").click(timeout=15000)
    _in(page)


def test_the_tick_is_there_only_where_the_browser_could_do_it(page: Page, company):
    _the_provider_is_linked(page, by_itself=False)
    _press(page)
    open_account(page, "sign-in")
    expect(page.locator("#us-identities-body")).to_contain_text(NAME, timeout=10000)
    expect(page.locator("#us-not-by-itself")).to_have_count(0)


# --------------------------------------------------------------------------- a vault as it was

def test_a_password_sign_in_keeps_nothing_and_asks_nothing(page: Page, company, fresh_user):  # noqa: F811
    _login(page, fresh_user["_username"], fresh_user["_password"])
    page.wait_for_timeout(1500)
    assert company.notes == 0 and _kept(page) is None
    _the_next_day(page)
    tab = _a_new_tab(page)
    _sign_in_page(tab)
    tab.wait_for_timeout(1000)
    assert company.tries == [] and company.notes == 0
