"""UI: one person with the vault open in two tabs and on two devices, in real browsers.

  * a call rings in one tab of each browser, and stops in all of them, on every device, the moment it is answered,
    declined or given up; the tab that rang closed, the next one rings on; an Accept that does not reach the vault
    puts the call back in front of the person;
  * a page left open on an empty desk says after three minutes that it is in front of nobody, so the phone gets its
    notice, and says otherwise again at the first key; what came to an open conversation meanwhile is unread until
    then; a call that nobody answered says the same at once;
  * a conversation read on one device takes its notice from the other, where the vault is open there or the push that
    closes it arrives; the notice of a newer message, of a missed call and of another conversation stays;
  * a password changed on one device ends the page open on the other within seconds, with the reason on its sign-in
    screen, and with a word about a message half written, of which nothing stays in the browser.
"""
import json
import time
import uuid

import pytest
from playwright.sync_api import Page, expect

from _call_keyed import V1, key_of
from conftest import ApiClient, BASE_URL, unique
from test_api_calls import TAB_A, calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_ui_push import (FAKE_PUSH, _listed_worker, _notices, _turn_on, _until, notices_browser,  # noqa: F401
                          person)  # noqa: F401 -- notices_browser and person are fixtures

# In a Chromium started here (see notices_browser), whichever browser the run is for: another's run leaves them out.
pytestmark = [pytest.mark.ui, pytest.mark.only_browser("chromium")]

# Whether this tab rings now, and how often it began to: the page's own sounds, as it asks for them.
RINGS = """(() => {
    window.__rang = 0;
    window.__rings = false;
    let real;
    Object.defineProperty(window, 'Sounds', { configurable: true, get: () => real, set: (v) => {
        real = Object.assign({}, v, {
            cue: (name) => { if (name === 'ring') { window.__rang += 1; window.__rings = true; } return v.cue(name); },
            quiet: () => { window.__rings = false; return v.quiet(); },
        });
    } });
})()"""
# Another window or tab is in front of this one: a driven page always says that it is in front itself.
BEHIND = """(on) => {
    document.hasFocus = () => !on;
    window.dispatchEvent(new Event(on ? 'blur' : 'focus'));
}"""


def _sign_in(page: Page, user):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    _listens(page)


def _listens(page: Page):
    page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)


def _hears(page: Page):
    """Pressed once, as somebody who uses the tab does: from then on it can make a sound."""
    page.locator('.sidebar-item[data-section="dashboard"]').click()
    page.wait_for_function("() => window.Sounds.context().state === 'running'", timeout=5000)


@pytest.fixture
def devices(notices_browser):  # noqa: F811
    """make(): a browser of its own, another device of the person's. No page of theirs may fail."""
    contexts, errors = [], []

    def make(*scripts, **options):
        context = notices_browser.new_context(base_url=BASE_URL, permissions=["notifications"], **options)
        for script in scripts:
            context.add_init_script(script)
        context.on("page", lambda p: p.on("pageerror", lambda e: errors.append(str(e))))
        contexts.append(context)
        return context

    yield make
    for context in contexts:
        context.close()
    assert errors == []


@pytest.fixture
def ada(admin):
    """Someone who writes and calls, over the API."""
    made = admin.create_user(username=unique("ada"))
    client = ApiClient(BASE_URL)
    client.login(made["_username"], made["_password"])
    client.username = made["_username"]
    yield client
    try:
        admin.delete_user(made["id"])
    except Exception:  # noqa: BLE001
        pass


def _conversation(ada, person):
    r = ada.post("/chat/conversations", json={"people": [person["id"]]})
    assert r.status_code == 200, r.text
    return r.json()["conversation"]["id"]


def _call(ada, cid):
    r = ada.post(f"/chat/conversations/{cid}/calls", json={"kind": "audio", "device": TAB_A, "media": V1})
    assert r.status_code == 200, r.text
    return r.json()["call"]["id"]


# --------------------------------------------------------------------------- a call

def _ring_state(tabs):
    return [(t.evaluate("() => window.__rings"), t.evaluate("() => window.__rang")) for t in tabs]


def _in_one_tab_each(browsers):
    return all(sorted(rings for rings, _ in _ring_state(tabs)) == [False] * (len(tabs) - 1) + [True]
               for tabs in browsers)


@pytest.mark.parametrize("how", ["declined", "answered elsewhere", "given up"])
def test_a_call_rings_in_one_tab_of_each_browser_and_stops_in_all_at_once(devices, person, ada, calls_on,  # noqa: F811
                                                                         how):
    laptop, phone = devices(RINGS), devices(RINGS, viewport={"width": 390, "height": 844}, has_touch=True)
    one, held = laptop.new_page(), phone.new_page()
    _sign_in(one, person)
    two = laptop.new_page()
    two.goto("/")
    _listens(two)
    for page in (one, two):
        _hears(page)
    held.touchscreen.tap(200, 5)
    _sign_in(held, person)
    held.wait_for_function("() => window.Sounds.context().state === 'running'", timeout=5000)
    one.evaluate(BEHIND, True)                              # the laptop's second tab is the one in front
    browsers = [[one, two], [held]]
    cid = _conversation(ada, person)

    call = _call(ada, cid)
    everywhere = [one, two, held]
    for page in everywhere:
        expect(page.locator(".call-incoming")).to_have_count(1, timeout=10000)
    _until(lambda: _in_one_tab_each(browsers), "the call does not ring in one tab of each browser", seconds=8)
    one.wait_for_timeout(2500)                              # nor does another tab begin later
    assert _in_one_tab_each(browsers)
    assert _ring_state([one, two]) == [(False, 0), (True, 1)], "the tab in front is the one that rings"

    if how == "declined":
        two.locator(".call-incoming").get_by_role("button", name="Decline").click()
    elif how == "given up":
        assert ada.post(f"/chat/calls/{call}/end", json={"device": TAB_A}).status_code == 200
    else:
        # A third device, over the API: none of these pages took it.
        other = ApiClient(BASE_URL)
        other.login(person["_username"], person["_password"])
        answered = other.post(f"/chat/calls/{call}/answer",
                              json={"device": "answersElsewhereAA", "media": V1, "key": key_of("answersElsewhereAA")})
        assert answered.status_code == 200, answered.text
    for page in everywhere:
        expect(page.locator(".call-incoming")).to_have_count(0, timeout=4000)
    assert [rings for rings, _ in _ring_state(everywhere)] == [False] * 3
    one.wait_for_timeout(2000)                              # and no tab takes over from the one that stopped
    assert [rings for rings, _ in _ring_state(everywhere)] == [False] * 3
    assert sum(rang for _, rang in _ring_state(everywhere)) == 2
    if how == "answered elsewhere":
        ada.post(f"/chat/calls/{call}/end", json={"device": TAB_A})


def test_the_ring_goes_on_in_the_next_tab_when_the_ringing_one_is_closed(devices, person, ada, calls_on):  # noqa: F811
    laptop = devices(RINGS)
    one = laptop.new_page()
    _sign_in(one, person)
    two = laptop.new_page()
    two.goto("/")
    _listens(two)
    for page in (one, two):
        _hears(page)
    one.evaluate(BEHIND, True)
    _call(ada, _conversation(ada, person))
    _until(lambda: _ring_state([one, two]) == [(False, 0), (True, 1)], "the tab in front does not ring", seconds=8)
    two.close()
    _until(lambda: _ring_state([one]) == [(True, 1)], "no other tab rings on", seconds=8)
    one.locator(".call-incoming").get_by_role("button", name="Decline").click()
    assert _ring_state([one]) == [(False, 1)]


@pytest.mark.parametrize("fails", ["config*", "*/answer"])
def test_an_accept_that_does_not_reach_the_vault_puts_the_call_back_in_every_tab(devices, person, ada,  # noqa: F811
                                                                                 calls_on, fails):  # noqa: F811
    """One request is lost each time that tab sends it, its others and the live line are unharmed: the call must not
    vanish while the caller still hears it ring. A card that goes fades for a moment, so the cards of before the press
    are marked, and only another one counts as the call shown again."""
    laptop = devices(RINGS)
    laptop.grant_permissions(["notifications", "microphone"], origin=BASE_URL)
    one = laptop.new_page()
    _sign_in(one, person)
    two = laptop.new_page()
    two.goto("/")
    _listens(two)
    tabs = (one, two)
    for page in tabs:
        _hears(page)
        page.evaluate("""() => { navigator.mediaDevices.getUserMedia = async () => {
            const c = new AudioContext(); return c.createMediaStreamDestination().stream; }; }""")
    call = _call(ada, _conversation(ada, person))
    for page in tabs:
        expect(page.locator(".call-incoming")).to_have_count(1, timeout=10000)
    for page in tabs:
        page.evaluate("() => { document.querySelector('.call-incoming').dataset.before = ''; }")
    two.route(f"**/chat/calls/{fails}", lambda route: route.abort())
    two.locator(".call-incoming").get_by_role("button", name="Accept").first.click()
    said = two.locator(".toast", has_text="The vault could not be reached, so the call was not answered.")
    expect(said).to_be_visible(timeout=10000)
    for page in tabs:
        expect(page.locator(".call-incoming:not([data-before])")).to_have_count(1, timeout=10000)
        expect(page.locator(".call-incoming[data-before]")).to_have_count(0, timeout=5000)
    _until(lambda: _in_one_tab_each([tabs]), "the call shows again and rings nowhere")
    assert [c["state"] for c in ada.get("/chat/calls/live").json()["calls"]] == ["ringing"]
    ada.post(f"/chat/calls/{call}/end", json={"device": TAB_A})
    for page in tabs:
        expect(page.locator(".call-incoming")).to_have_count(0, timeout=10000)


# --------------------------------------------------------------------------- an empty desk

def _unread(laptop, cid):
    return next(c["unread"] for c in laptop.get("/chat/conversations").json()["conversations"] if c["id"] == cid)


def _read_to_the_end(laptop, cid):
    c = next(c for c in laptop.get("/chat/conversations").json()["conversations"] if c["id"] == cid)
    return c["last_read_seq"] == c["last_seq"]


def _another_device(person):  # noqa: F811
    client = ApiClient(BASE_URL)
    client.login(person["_username"], person["_password"])
    return client


def _open_conversation(page: Page, cid):
    page.locator('.sidebar-item[data-section="chats"]').click()
    page.locator(f'#chat-list [data-conversation-id="{cid}"]').click()
    expect(page.locator(".chat-main .chat-input")).to_be_visible(timeout=10000)
    assert page.evaluate("(cid) => window.Chat.visibleIn(cid)", cid) is True


def test_what_comes_to_a_conversation_left_open_is_unread_until_somebody_moves_the_mouse(devices, person,  # noqa: F811
                                                                                         ada):
    page = devices().new_page()
    page.clock.install()
    _sign_in(page, person)
    server, cid = _another_device(person), _conversation(ada, person)
    ada.post(f"/chat/conversations/{cid}/messages", json={"text": "hello"})
    page.wait_for_timeout(1000)
    _open_conversation(page, cid)
    _until(lambda: _unread(server, cid) == 0, "the message in front of the person is not read", page=page)
    page.mouse.move(300, 300)
    page.clock.fast_forward("03:10")
    ada.post(f"/chat/conversations/{cid}/messages", json={"text": "are you there?"})
    expect(page.locator(".chat-main")).to_contain_text("are you there?", timeout=10000)
    page.wait_for_timeout(1500)
    assert _unread(server, cid) == 1, "a page nobody is at read the message"
    page.mouse.move(340, 320)
    page.mouse.move(360, 340)
    _until(lambda: _unread(server, cid) == 0, "somebody is back, and the message in front of them stays unread",
           page=page)


def test_a_call_nobody_answered_is_not_read_by_the_conversation_left_open(devices, person, ada, calls_on):  # noqa: F811
    """Used a moment before: the three minutes are not over, and nobody was there to answer. What is written next is
    unread too, so the phone gets it."""
    page = devices().new_page()
    _sign_in(page, person)
    server, cid = _another_device(person), _conversation(ada, person)
    ada.post(f"/chat/conversations/{cid}/messages", json={"text": "hello"})
    page.wait_for_timeout(1000)
    _open_conversation(page, cid)
    _until(lambda: _read_to_the_end(server, cid), "the message in front of the person is not read", page=page)
    call = _call(ada, cid)
    expect(page.locator(".call-incoming")).to_have_count(1, timeout=10000)
    page.wait_for_timeout(1000)
    ada.post(f"/chat/calls/{call}/end", json={"device": TAB_A})
    expect(page.locator(".call-incoming")).to_have_count(0, timeout=10000)
    expect(page.locator(".chat-main")).to_contain_text("Missed", timeout=10000)
    page.wait_for_timeout(2500)
    assert not _read_to_the_end(server, cid), "the page read the missed call by itself"
    ada.post(f"/chat/conversations/{cid}/messages", json={"text": "call me back"})
    expect(page.locator(".chat-main")).to_contain_text("call me back", timeout=10000)
    page.wait_for_timeout(1500)
    assert _unread(server, cid) == 2, "the page read the missed call or the message after it by itself"
    page.keyboard.press("Shift")
    _until(lambda: _read_to_the_end(server, cid), "somebody is back, and what came stays unread", page=page)


def test_a_page_nobody_uses_for_three_minutes_says_so_and_a_key_brings_it_back(devices, person):  # noqa: F811
    page = devices(FAKE_PUSH).new_page()
    said = []
    page.on("request", lambda r: said.append(r.post_data_json["here"]) if r.url.endswith("/push/here") else None)
    page.clock.install()
    _sign_in(page, person)
    _turn_on(page)
    page.locator("#push-notices-modal .modal-close").click()
    _until(lambda: said and said[-1] is True, "the page never said that somebody is at it", page=page)
    page.clock.fast_forward("02:50")
    page.wait_for_timeout(1500)
    assert False not in said, said
    page.clock.fast_forward("00:20")
    page.clock.fast_forward("00:05")                        # changes are said at most every few seconds
    _until(lambda: said[-1] is False, "the page still says that somebody is at it", page=page)
    page.clock.fast_forward("05:00")
    page.wait_for_timeout(1500)
    assert said[-1] is False, "nobody came back, and the page says somebody did"
    page.keyboard.press("Shift")
    page.clock.fast_forward("00:05")
    _until(lambda: said[-1] is True, "a key pressed did not bring the page back", page=page)
    assert set(said) == {True, False} and "minute" not in json.dumps(said)


# --------------------------------------------------------------------------- read on another device

def _with_worker(page: Page, sign_in):
    """Signs in on ``page`` and gives deliver(notice): a push as the vault's worker receives it."""
    cdp = page.context.new_cdp_session(page)
    found = []
    cdp.on("ServiceWorker.workerRegistrationUpdated",
           lambda e: found.extend(r for r in e["registrations"] if not r.get("isDeleted")))
    cdp.send("ServiceWorker.enable")
    sign_in()
    page.evaluate("""async () => { await navigator.serviceWorker.register('/download-sw.js', { scope: '/' });
                                   await navigator.serviceWorker.ready; }""")
    registration = _listed_worker(page, found)

    def deliver(data):
        cdp.send("ServiceWorker.deliverPushMessage", {"origin": BASE_URL, "registrationId": registration,
                                                       "data": json.dumps(data)})
    return deliver


def _shown(page: Page):
    return sorted(_notices(page, "n.tag"))


def _notice(cid, **more):
    return dict({"v": 1, "kind": "message", "title": "ada", "body": "New message", "tag": f"chat-{cid}",
                 "url": f"/#chat={cid}", "ring": False, "at": int(time.time() * 1000)}, **more)


def test_a_conversation_read_on_the_laptop_takes_its_notice_from_the_phone(devices, person, ada):  # noqa: F811
    phone = devices().new_page()
    deliver = _with_worker(phone, lambda: _sign_in(phone, person))
    phone.evaluate(BEHIND, True)                            # open there, and not in front
    laptop = ApiClient(BASE_URL)
    laptop.login(person["_username"], person["_password"])
    cid, other = _conversation(ada, person), str(uuid.uuid4())
    seq = ada.post(f"/chat/conversations/{cid}/messages", json={"text": "hello"}).json()["message"]["seq"]
    phone.wait_for_timeout(1500)
    deliver(_notice(cid))
    deliver(_notice(other))
    both = sorted([f"chat-{cid}", f"chat-{other}"])
    _until(lambda: _shown(phone) == both, "the notices are not shown")
    phone.wait_for_timeout(1500)
    assert _shown(phone) == both, "a notice went while its conversation is unread"
    assert laptop.post(f"/chat/conversations/{cid}/read", json={"seq": seq}).status_code == 200
    _until(lambda: _shown(phone) == [f"chat-{other}"], "the notice of the conversation read is still shown")

    # The next message's notice, which the page hears of later than the phone, and a missed call: both stay while the
    # page there only learns, again and again, what was read elsewhere.
    call = f"call-{uuid.uuid4()}"
    deliver(_notice(cid, seq=seq + 1))
    deliver(_notice(cid, kind="missed", body="Missed call", tag=call))
    news = sorted([f"chat-{cid}", f"chat-{other}", call])
    _until(lambda: _shown(phone) == news, "the notices are not shown")
    phone.evaluate("() => window.dispatchEvent(new CustomEvent('dockvault:catch-up'))")
    phone.wait_for_timeout(1500)
    assert _shown(phone) == news, "a notice of something newer went with what was read"
    # The person looks at the conversation on the phone: the missed call is no news any more.
    phone.evaluate(BEHIND, False)
    _open_conversation(phone, cid)
    _until(lambda: _shown(phone) == sorted([f"chat-{cid}", f"chat-{other}"]),
           "the missed call looked at is still shown")

    # And with no page of the vault there: the push that says what was read.
    phone.goto("about:blank")
    phone.goto("/static/assets/logo-small.png")
    deliver(_notice(other, kind="missed", body="Missed call", tag=call))
    deliver(_notice(other, kind="read", read=[f"chat-{other}", f"chat-{cid}"]))
    _until(lambda: _shown(phone) == [call],
           "the push that says what was read left a message's notice, or took a call's")


# --------------------------------------------------------------------------- the session ended on another device

def test_a_password_changed_on_the_laptop_ends_the_page_on_the_phone_with_the_reason(devices, person):  # noqa: F811
    phone = devices().new_page()
    _sign_in(phone, person)
    sockets = []
    phone.on("websocket", lambda s: sockets.append(s.url))
    phone.wait_for_timeout(1500)                            # its line stands and knows the session
    laptop = ApiClient(BASE_URL)
    laptop.login(person["_username"], person["_password"])
    changed = time.monotonic()
    r = laptop.patch("/users/me", json={"current_password": person["_password"],
                                        "new_password": "Another-Phrase-4417!x"})
    assert r.status_code == 200, r.text
    expect(phone.locator("#login-screen")).to_be_visible(timeout=12000)
    assert time.monotonic() - changed < 12
    note = phone.locator("#login-error")
    expect(note).to_have_text("Your password was changed. Sign in again.", timeout=10000)
    assert sockets == [], "the page opened its line again with a session that has ended"


WORDS = "Half a sentence nobody else may read 7041"


@pytest.mark.parametrize("who", ["the vault", "the person"])
def test_a_message_half_written_when_the_session_ends_is_named_and_kept_nowhere(devices, person,  # noqa: F811
                                                                                ada, who):
    browser = devices()
    page = browser.new_page()
    _sign_in(page, person)
    cid = _conversation(ada, person)
    ada.post(f"/chat/conversations/{cid}/messages", json={"text": "hello"})
    page.wait_for_timeout(1000)
    _open_conversation(page, cid)
    other = browser.new_page()                              # a second tab, in which nothing is being written
    other.goto("/")
    _listens(other)
    page.locator(".chat-main .chat-input").fill(WORDS)
    changed = "Your password was changed. Sign in again."
    lost = "The message you were writing was not sent."
    if who == "the vault":
        r = _another_device(person).patch("/users/me", json={"current_password": person["_password"],
                                                             "new_password": "Another-Phrase-4417!x"})
        assert r.status_code == 200, r.text
        says = {page: f"{changed} {lost}", other: changed}
    else:
        other.click("#profile-btn")
        other.click("#dropdown-logout-btn")
        says = {page: f"Signed out in another tab. {lost}", other: ""}
    for tab, reason in says.items():
        expect(tab.locator("#login-screen")).to_be_visible(timeout=12000)
        # The page put in the place of the one that showed the app: that one is gone from the document.
        tab.wait_for_function("() => document.readyState === 'complete' && !window.Chat._state.me")
        expect(tab.locator("#login-error")).to_have_text(reason, timeout=10000)
        tab.wait_for_timeout(2500)
        expect(tab.locator("#login-error")).to_have_text(reason)
        kept = tab.evaluate("""async () => JSON.stringify([window.name, Object.entries(localStorage),
            Object.entries(sessionStorage), document.documentElement.outerHTML,
            Array.from(document.querySelectorAll('input, textarea'), (f) => f.value),
            history.state, (await indexedDB.databases()).map((d) => d.name)])""")
        assert WORDS not in kept and "7041" not in kept, "the half-written message is still in the browser"


def test_a_tab_that_opens_again_by_itself_says_that_a_half_written_message_was_not_sent(devices, person,  # noqa: F811
                                                                                        ada):
    """Signed in again in the other tab, the first one leaves its sign-in screen, perhaps before anybody read it."""
    browser = devices()
    page = browser.new_page()
    _sign_in(page, person)
    cid = _conversation(ada, person)
    ada.post(f"/chat/conversations/{cid}/messages", json={"text": "hello"})
    page.wait_for_timeout(1000)
    _open_conversation(page, cid)
    other = browser.new_page()
    other.goto("/")
    _listens(other)
    page.locator(".chat-main .chat-input").fill(WORDS)
    other.click("#profile-btn")
    other.click("#dropdown-logout-btn")
    for tab in (page, other):
        expect(tab.locator("#login-screen")).to_be_visible(timeout=12000)
        tab.wait_for_function("() => typeof _pageEnded !== 'undefined' && !_pageEnded && !authToken "
                              "&& document.readyState === 'complete'", timeout=15000)
    other.fill("#username", person["_username"])
    other.fill("#password", person["_password"])
    other.click("#login-form button[type=submit]")
    for tab in (page, other):
        expect(tab.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    lost = page.locator(".toast", has_text="The message you were writing was not sent.")
    expect(lost).to_be_visible(timeout=10000)
    expect(other.locator(".toast", has_text="was not sent")).to_have_count(0)
    assert WORDS not in page.evaluate("() => JSON.stringify([{...localStorage}, {...sessionStorage}, window.name])")
