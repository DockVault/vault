"""A long name without a break in it (a file's, a person's) stays inside what shows it, at every width.

  * a message at the edge of the page that names a long file: its cross can still be pressed and nothing is cut off;
  * a question that names a long group stays inside its dialog;
  * in a group's chat, a person's long name wraps, and the time beside it stays on one line, inside the message list.
"""
import pytest
from playwright.sync_api import Browser, expect

from conftest import BASE_URL, ApiClient, unique

pytestmark = pytest.mark.ui

LONG_FILE = "V" * 6 + "_annual_report_2026_final_signed_copy_for_the_board_and_the_auditors.pdf"
WIDTHS = [1280, 390, 320]
SKINS = ["v1", "v2"]


@pytest.fixture
def people(admin):
    made = []

    def one(name):
        made.append(admin.create_user(username=unique(name)))
        return made[-1]

    yield one
    for person in made:
        admin.delete_user(person["id"])


@pytest.fixture
def signed_in(browser: Browser):
    contexts = []

    def one(person, width, skin):
        context = browser.new_context(base_url=BASE_URL, viewport={"width": width, "height": 800},
                                      reduced_motion="reduce")
        contexts.append(context)
        page = context.new_page()
        page.add_init_script(f"localStorage.setItem('ui', '{skin}');")
        page.goto("/")
        page.fill("#username", person["_username"])
        page.fill("#password", person["_password"])
        page.click("#login-form button[type=submit]")
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        page.wait_for_load_state("networkidle")
        return page

    yield one
    for context in contexts:
        context.close()


@pytest.mark.parametrize("skin", SKINS)
def test_a_message_and_a_question_with_a_long_name_stay_in_the_window(signed_in, people, skin):
    page = signed_in(people("ln"), 1280, skin)
    for width in WIDTHS:
        page.set_viewport_size({"width": width, "height": 800})
        page.evaluate("""(name) => { document.querySelectorAll('.toast').forEach((t) => t.remove());
            showToast('Copied: ' + name + '. Open "Copied Items" to paste.', 'info', 0); }""", LONG_FILE)
        toast = page.locator(".toast")
        expect(toast).to_have_count(1)
        page.wait_for_function("""() => { const t = document.querySelector('.toast');       // it has slid in
            return !t.getAnimations().length && getComputedStyle(t).transform === 'none'; }""", timeout=5000)
        seen = toast.evaluate("""(t) => {
            const box = t.getBoundingClientRect(), cross = t.querySelector('.toast-close').getBoundingClientRect();
            const words = document.createRange(); words.selectNodeContents(t.querySelector('.toast-message'));
            const at = document.elementFromPoint(cross.left + cross.width / 2, cross.top + cross.height / 2);
            return { left: box.left, right: box.right, cross: cross.right, words: words.getBoundingClientRect().right,
                pressed: !!at && !!at.closest('.toast-close'), window: window.innerWidth }; }""")
        assert seen["left"] >= 0 and seen["right"] <= seen["window"], (width, seen)
        assert seen["cross"] <= seen["right"] and seen["words"] <= seen["right"] and seen["pressed"], (width, seen)
        toast.locator(".toast-close").click()
        expect(toast).to_have_count(0)

        page.evaluate("(name) => { showConfirm('Delete the group ' + name + '?', 'Delete group'); }", "W" * 50)
        expect(page.locator("#confirm-modal.active")).to_be_visible()
        seen = page.evaluate("""() => { const m = document.getElementById('confirm-modal-message');
            const words = document.createRange(); words.selectNodeContents(m);
            const box = m.closest('.modal-content');
            return { words: words.getBoundingClientRect().right, right: box.getBoundingClientRect().right,
                over: box.scrollWidth - box.clientWidth }; }""")
        assert seen["words"] <= seen["right"] and seen["over"] <= 0, (width, seen)
        page.keyboard.press("Escape")


@pytest.mark.parametrize("skin", SKINS)
def test_a_long_name_in_a_groups_chat_wraps_and_its_time_stays_whole(signed_in, people, skin):
    ada, eve, writer = people("ln"), people("le"), people("a_very_long_username_of_somebody_who")
    api = ApiClient(BASE_URL)
    api.login(writer["_username"], writer["_password"])
    made = api.post("/chat/conversations", json={"title": "Long names", "people": [ada["id"], eve["id"]]})
    assert made.status_code in (200, 201), made.text
    chat = made.json()["conversation"]["id"]
    assert api.post(f"/chat/conversations/{chat}/messages", json={"text": "hello"}).ok
    page = signed_in(ada, 1280, skin)
    for width in WIDTHS:
        page.set_viewport_size({"width": width, "height": 800})
        page.goto(f"/?{width}#chat={chat}")         # loaded each time: a link in an open tab opens in Chromium only
        expect(page.locator(".chat-main .chat-msg-head").first).to_be_visible(timeout=15000)
        page.wait_for_timeout(300)
        seen = page.evaluate("""() => {                          // the list may be drawn again at any moment
            const h = document.querySelector('.chat-main .chat-msg-head');
            h.querySelector('.chat-time').textContent = '10:43 \u03c0.\u03bc.';   // as a language with a space there
            const name = h.querySelector('.chat-sender').getBoundingClientRect();
            const time = h.querySelector('.chat-time').getBoundingClientRect();
            const list = h.closest('.chat-messages').getBoundingClientRect();
            const lines = new Set(Array.from(h.querySelector('.chat-time').getClientRects(), (r) => Math.round(r.top)));
            return { name: name.right, time: [time.left, time.right], list: list.right, lines: lines.size,
                high: time.height,
                letters: parseFloat(getComputedStyle(h.querySelector('.chat-time')).fontSize) }; }""")
        assert seen["name"] <= seen["time"][0] + 0.5 and seen["time"][1] <= seen["list"] + 0.5, (width, seen)
        assert seen["high"] < 2 * seen["letters"], (width, "the time goes over two lines", seen)
        # Who started the group stands in a line of its own, in the middle: its ends were cut off on both sides.
        line = page.evaluate("""() => { const s = document.querySelector('.chat-main .chat-system');
            const at = s.getBoundingClientRect(), list = s.closest('.chat-messages').getBoundingClientRect();
            return [s.textContent, at.left - list.left, list.right - at.right, s.scrollWidth - s.clientWidth]; }""")
        assert writer["_username"] in line[0] and line[1] >= 0 and line[2] >= 0 and line[3] <= 0, (width, line)
