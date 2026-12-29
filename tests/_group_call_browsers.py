"""An encrypted group call among real browsers, for the tests of static/js/group_calls.js: up to six people, each with a
browser of their own, Chromium or Firefox. What a page is given, and what is kept of its frames, is as for a call
between two (tests/_call_page.py).

- ``crew`` is the fixture: ``crew("chromium", "firefox", "chromium")`` signs three people of one conversation in.
  Whoever comes later into a call offers to those who are there.
- ``Crew.starts(n)`` and ``Crew.joins(n)`` press the buttons of the page; ``Crew.everyone(...)`` waits until each of
  these pages hears each of the others.
- ``GROUP`` keeps every setup message a page sends and every number of a check it shows, and hands each group-call
  event to ``window.__meddle`` first, which may change it or, by answering false, keep it.
"""
import re
import time

import pytest
from playwright.sync_api import expect

import _call_page as cp
from _browsers import needs
from conftest import ApiClient, BASE_URL, unique

GROUP = """(() => {
    window.__setup = []; window.__numbers = [];
    new MutationObserver(() => {
        const own = document.getElementById('group-call-check-own');
        const shown = own && own.textContent;
        if (shown && !window.__numbers.includes(shown)) window.__numbers.push(shown);
    }).observe(document, { subtree: true, childList: true, characterData: true });
    window.addEventListener('dockvault:group-call', (e) => {
        if (window.__meddle && window.__meddle(e.detail) === false) e.stopImmediatePropagation();
    });
    const real = window.fetch;
    window.fetch = (url, options) => {
        if (/group-calls\\/[^/]+\\/signal$/.test(String(url)) && options && options.body) {
            const { to_user: to, data } = JSON.parse(options.body);
            window.__setup.push({ to, type: data.type, gen: data.gen, try: data.try || 0 });
        }
        return real(url, options);
    };
})();"""

# One other person as this page has them: connected, encrypted, and the sound of their microphone opened.
HEARD = """(one) => one.connected && !!one.peer.shows.audio"""

EVERYONE = f"""(others) => {{
    const call = window.GroupCalls._state.call;
    const each = call && call.mesh ? call.mesh.each : [];
    return others.every((id) => each.some((one) => one.person === id && ({HEARD})(one)));
}}"""

# How it stands with everybody, for a test that fails to say why.
STANDS = """() => {
    const call = window.GroupCalls._state.call;
    const over = document.querySelector('#group-call-ended .call-ended');
    if (!call && over) return `the call ended here: '${over.dataset.why}' (${over.innerText.replace(/\\s+/g, ' ')})`;
    if (!call || !call.mesh) return call ? 'no encryption' : 'no call';
    return call.mesh.each.map(({ shown, wrong, late, flows, connected, peer }) => ({
        shown, wrong, late, flows, connected, ...(peer ? {
            shows: peer.shows, gen: peer.gen, theirs: peer.theirs, offerer: !!peer.offerer,
            ...(peer.pc ? { connection: peer.pc.connectionState, signaling: peer.pc.signalingState,
                ends: peer.pc.getSenders().map((s) => s.transport && s.transport.state) } : null) } : null),
    }));
}"""


class Crew:
    def __init__(self, users, names, pages, title, conversation, errors):
        self.users, self.names, self.pages, self.title = users, names, pages, title
        self.conversation, self.errors = conversation, errors
        self.ids = [str(user["id"]) for user in users]

    def opens(self, n):
        page = self.pages[n]
        page.click("#nav-chats")
        item = page.locator(".chat-item", has_text=self.title)
        expect(item.first).to_be_visible(timeout=15000)
        item.first.click()
        expect(page.locator(".chat-head-title")).to_have_text(self.title, timeout=15000)

    def starts(self, n, video=False):
        words = "With video" if video else "Start a group call"
        self.pages[n].locator(".group-call-start-btn", has_text=words).click()
        expect(self.pages[n].locator(".group-call-stage")).to_be_visible(timeout=20000)

    def joins(self, n, video=False):
        card = self.pages[n].locator(".group-call-card")
        expect(card).to_be_visible(timeout=15000)
        card.get_by_role("button", name="Join with video" if video else "Join", exact=True).click()
        # The page waits for somebody it cannot reach, 20 seconds at most.
        expect(self.pages[n].locator(".group-call-stage")).to_be_visible(timeout=30000)

    def leaves(self, n):
        self.pages[n].locator(".group-call-stage").get_by_role("button", name="Leave the call", exact=True).click()
        expect(self.pages[n].locator(".group-call-stage")).to_have_count(0, timeout=10000)

    def hears(self, n, *others, timeout=30000):
        try:
            self.pages[n].wait_for_function(EVERYONE, arg=[self.ids[m] for m in others], timeout=timeout)
        except Exception:
            print(f"{self.names[n]}:", self.pages[n].evaluate(STANDS))
            raise

    def everyone(self, *who, timeout=30000):
        """Each of these pages hears each of the others."""
        for n in who:
            self.hears(n, *[m for m in who if m != n], timeout=timeout)

    def calls(self, *who, video=False):
        """These people in one call: the first one begins it, the others come one after the other."""
        for at, n in enumerate(who):
            self.starts(n, video) if at == 0 else self.joins(n, video)
            self.everyone(*who[:at + 1])

    def reloads(self, n):
        page = self.pages[n]
        page.reload()
        page.wait_for_function("() => window.dockvaultSocketState === 'open' && !!window.GroupCalls", timeout=30000)
        page.evaluate(LINES)
        self.opens(n)

    def comes_back_elsewhere(self, n):
        """This person joins from another window: the place in the call moves there."""
        self.pages[n] = self.another_window(n)
        self.opens(n)
        self.joins(n)

    def offered(self, n):
        """Whom this page made an offer to, by their place, for each new connection."""
        sent = self.pages[n].evaluate("() => window.__setup")
        return [self.ids.index(one["to"]) for one in sent if one["type"] == "offer" and not one["try"]]

    def tile(self, n, m):
        """The tile of the one on the page of the other."""
        return self.pages[n].locator(f".group-call-tile[data-user='{self.ids[m]}']")

    def frames(self, n, m, side: str, media: str, at: str) -> list:
        """Every frame between this page and one person, on every connection it had with them, as bytes: side 'send' or
        'receive', at 'in' or 'out' of the worker."""
        self.pages[n].evaluate(LINES)
        lines = self.pages[n].evaluate("(id) => window.__linesOf[id] || []", self.ids[m])
        got = self.pages[n].evaluate("""([ids, at]) => ids.flatMap((id) => (window.__taps[id] || { [at]: [] })[at])
            .map((b) => btoa(Array.from(b, (x) => String.fromCharCode(x)).join('')))""",
                                     [[f"{line} {side} {media}" for line in lines], at])
        return [cp.base64.b64decode(one) for one in got]

    def opened(self, n) -> dict:
        """How many frames of sound this page has opened from each of the others, by their place, on which line."""
        stands = self.pages[n].evaluate(STANDS)
        assert not isinstance(stands, str), f"{self.names[n]}: {stands}"
        got = self.pages[n].evaluate("""async () => {
            const { mesh } = window.GroupCalls._state.call;
            const { streams } = await mesh.seal.frames.tell({ op: 'alive' });
            return mesh.each.filter((one) => one.peer).map(({ person, connected, peer: { link } }) => [person,
                { line: link.line, connected, frames: (streams[link.stream('audio', 'receive')] || {}).opened || 0 }]);
        }""")
        return {self.ids.index(person): one for person, one in got}

    def sound_goes_on(self, *who, within=30):
        """Each of these pages opens more sound of each of the others, half a second's worth between two looks at the
        same connection."""
        wanted = {(n, m) for n in who for m in who if n != m}
        last, end = {n: self.opened(n) for n in who}, time.monotonic() + within
        while wanted:
            assert time.monotonic() < end, (f"no sound after {within} s", sorted(wanted), last,
                                            [self.pages[n].evaluate(STANDS) for n in who])
            self.pages[who[0]].wait_for_timeout(1000)
            now = {n: self.opened(n) for n in who}
            for n, m in list(wanted):
                was, one = last[n].get(m), now[n].get(m)
                if was and one and one["connected"] and one["line"] == was["line"] \
                        and one["frames"] >= was["frames"] + 25:
                    wanted.discard((n, m))
            last = now
        return last

    def own_errors(self) -> list:
        """The errors that are the page's own, not a refused request: a setup message still on its way as somebody
        left or the call ended is refused, and the browser notes every refused request. Nor the scripts of a test,
        which Chromium keeps out of the page's empty frame for the preview of an e-mail; nor the app's socket opened
        anew on another network, of which Firefox notes each one that was closed before it was open."""
        socket = re.compile(r"Firefox can.t establish a connection to the server at \S+/ws/monitor|"
                            r"The connection to \S+/ws/monitor was interrupted while the page was loading")
        return [e for e in self.errors if "Blocked script execution in 'about:blank'" not in e and not socket.search(e)
                and not any(f"status of {code}" in e for code in (404, 409))]


# The lines of each person's connections, by their id: kept from the first look on, as a closed connection is forgotten.
LINES = """() => {
    if (window.__linesOf) return;
    window.__linesOf = {};
    const note = () => {
        const call = window.GroupCalls._state.call;
        if (!call || !call.mesh) return;
        for (const { person, peer } of call.mesh.each) {
            const { line } = (peer && peer.link) || {};
            const kept = window.__linesOf[person] = window.__linesOf[person] || [];
            if (line && !kept.includes(line)) kept.push(line);
        }
    };
    note();
    setInterval(note, 5);
}"""


@pytest.fixture
def server(admin, group_calls_on):
    """Skips a test of calls through the media server where the vault has none, before it opens a browser: no other
    reason is given there."""
    if not admin.get("/admin/calls/media-server").json().get("ready"):
        pytest.skip("this vault has no media server for group calls")


@pytest.fixture
def crew(playwright, admin, browser_type_launch_args):
    browsers, users, opened = [], [], []

    def make(*engines, has=None, tapped=True):
        """``has``: what one page gets besides, by its place (what open_page takes)."""
        needs(playwright, *engines)                         # before anybody is made or signed in
        names = ("ada", "ben", "tom", "kim", "lea", "max", "eva")[:len(engines)]
        users.extend(admin.create_user(username=unique(name)) for name in names)
        c = ApiClient(BASE_URL)
        c.login(users[0]["_username"], users[0]["_password"])
        title = unique("Team")
        r = c.post("/chat/conversations", json={"people": [u["id"] for u in users[1:]], "title": title})
        assert r.status_code in (200, 201), r.text
        body = r.json()
        errors, pages = [], []

        def window(n):
            more = dict((has or {}).get(n) or {})
            more["init"] = [GROUP, *more.get("init", ())]
            if not tapped:
                more.setdefault("worker", cp.WORKER.read_text(encoding="utf-8"))
            page = cp.open_page(browsers[n], users[n], errors, engine=engines[n], **more)
            page.evaluate(LINES)
            opened.append((users[n]["_username"], page))
            return page
        for n, engine in enumerate(engines):
            browsers.append(cp.launch(playwright, engine, browser_type_launch_args))
            pages.append(window(n))
        one = Crew(users, [u["_username"] for u in users], pages, title,
                   body.get("id") or (body.get("conversation") or {}).get("id"), errors)
        one.another_window = window
        for n in range(len(engines)):
            one.opens(n)
        return one
    yield make
    cp.why_over(opened)
    for browser in browsers:
        browser.close()
    for user in users:
        try:
            admin.delete_user(user["id"])
        except Exception:  # noqa: BLE001
            pass
