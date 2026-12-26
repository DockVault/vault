"""The edit dialog's line for a storage limit that could not be loaded, drawn by a real browser in both skins.

tests/test_limits_from_host_page.py runs the page's functions in Node, which computes no style: it shows that the
line is shown and hidden. Here Chromium lays out the dialog's own markup from static/index.html under every
stylesheet the page loads, in the page's order, with the skin chosen the way the page chooses it
(static/js/ui-boot.js, from localStorage `ui`), and the page's own showEditUserModal opens it while GET /settings
fails. The line's words are then painted where the limit would be, inside the dialog and under nothing else, no
limit is offered, and the dialog's accessible description is the line. Opened again once the settings are read,
the limit is offered and the line is not drawn.

Nothing here asks the stack under test: the files come from this checkout and are served to the browser at an
address of its own (page.route). The tests are browser tests (ui) because the browser lanes are where Chromium is.
"""
import re
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.ui

STATIC = Path(__file__).resolve().parent.parent / "static"
INDEX = (STATIC / "index.html").read_text(encoding="utf-8")
APP = (STATIC / "js" / "app.js").read_text(encoding="utf-8")
ORIGIN = "http://editor.test"
WORDS = "The storage limit could not be loaded. Close and reopen this dialog to try again."


def _function(name: str) -> str:
    start = APP.index(f"function {name}(")
    start = APP.rindex("\n", 0, start) + 1
    return APP[start:APP.index("\n}\n", start) + 3]


def _element(html: str, start: int) -> str:
    """The <div> element that begins at ``start``, through its own closing tag."""
    depth, at = 0, start
    for tag in re.finditer(r"<(/?)div\b", html[start:]):
        depth += -1 if tag.group(1) else 1
        at = start + tag.end()
        if depth == 0:
            return html[start:html.index(">", at) + 1]
    raise AssertionError("the dialog's markup does not close")


def _page() -> str:
    head = INDEX[:INDEX.index("</head>")]
    sheets = re.findall(r'<link rel="stylesheet"[^>]*>', head)
    boot = re.search(r'<script src="/static/js/ui-boot\.js[^"]*"[^>]*></script>', head).group(0)
    dialogs = re.search(r'<script src="/static/js/dialogs\.js[^"]*"[^>]*></script>', INDEX).group(0)
    dialog = _element(INDEX, INDEX.index('<div id="edit-user-modal"'))
    functions = "".join(_function(name) for name in (
        "limitsFromHost", "limitsSetHere", "accountsMadeHere", "settingsKnown", "saySeesNothing",
        "showEditUserModal", "_editAddressAllowed", "renderUserQuotaField", "addQuotaChange"))
    # The dialog stands where it stands on the page: in the dashboard's screen, shown, in the dialogs' own <div>.
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
{chr(10).join(sheets)}
{boot}
</head>
<body>
<div id="dashboard-screen" class="screen active"><div>
{dialog}
</div></div>
{dialogs}
<script>
let currentSettings = {{}};
const answers = {{ '/users/u1': {{ id: 'u1', username: 'ann', email: null, role: 'user', is_active: true,
                                   storage_quota_bytes: null }} }};
const errors = [];
async function apiRequest(path) {{
    if (!(path in answers)) throw new Error('Server error: 503');
    return answers[path];
}}
function showError(message) {{ errors.push(message); }}
function formatBytes(n) {{ return n + ' B'; }}
function _gbFromBytes(n) {{ return n / 1024 ** 3; }}
{functions}
</script>
</body>
</html>
"""


def _serve(page_html):
    root = STATIC.resolve()

    def serve(route):
        url = route.request.url
        if not url.startswith(ORIGIN + "/"):
            route.abort()
            return
        path = url[len(ORIGIN):].split("?", 1)[0].split("#", 1)[0]
        if path == "/":
            route.fulfill(status=200, content_type="text/html; charset=utf-8", body=page_html)
            return
        if path.startswith("/static/"):
            file = (root / path[len("/static/"):]).resolve()
            if root in file.parents and file.is_file():
                route.fulfill(status=200, path=str(file))
                return
        route.fulfill(status=404, body="")
    return serve


def _open(page: Page, skin: str):
    """The page in ``skin``, every sheet it has on served and read, with the edit dialog opened while GET /settings
    fails. Returns the dialog and what the page reported going wrong."""
    failures = []
    page.on("pageerror", lambda exc: failures.append(str(exc)))
    page.set_viewport_size({"width": 1280, "height": 900})
    page.route("**/*", _serve(_page()))
    page.add_init_script(f"localStorage.setItem('ui', '{skin}')")
    page.goto(f"{ORIGIN}/")
    page.wait_for_function("id => { const s = document.getElementById(id).sheet; return !!s && !!s.cssRules.length; }",
                           arg=f"skin-{skin}")
    sheets = page.evaluate("""() => [...document.querySelectorAll('link[rel=stylesheet]')].map((l) => ({
        id: l.id, on: !l.disabled, read: !!(l.sheet && l.sheet.cssRules.length) }))""")
    assert [s["id"] for s in sheets if s["on"] and s["id"].startswith("skin-")] == [f"skin-{skin}"], sheets
    assert all(s["read"] for s in sheets if s["on"]), sheets
    assert len([s for s in sheets if s["on"]]) == len(sheets) - 1, "every sheet but the other skin's is on"
    assert page.evaluate("document.documentElement.getAttribute('data-ui')") == ("v2" if skin == "v2" else None)

    page.evaluate("showEditUserModal('u1')")
    dialog = page.get_by_role("dialog", name="Edit User")
    expect(dialog).to_be_visible()
    page.wait_for_function("() => document.getAnimations().every((a) => a.playState !== 'running')")
    return dialog, failures


@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_the_line_is_drawn_where_the_limit_would_be_and_read_with_the_dialog(page: Page, skin):
    dialog, failures = _open(page, skin)
    line = page.locator("#edit-user-limit-unknown")
    expect(line).to_be_visible()
    expect(line).to_have_text(WORDS)
    expect(dialog).to_have_accessible_description(WORDS)
    expect(page.locator("#edit-user-storage-quota")).to_be_hidden()
    expect(page.locator("#edit-user-quota-mode")).to_be_hidden()
    expect(page.locator("#edit-user-limits-from-host")).to_be_hidden()

    place = page.evaluate("""() => {
        const line = document.getElementById('edit-user-limit-unknown');
        const r = line.getBoundingClientRect();
        const box = document.querySelector('#edit-user-modal .modal-content').getBoundingClientRect();
        const active = document.getElementById('edit-user-active').getBoundingClientRect();
        const footer = document.querySelector('#edit-user-modal .modal-footer').getBoundingClientRect();
        const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        return { x: r.left, y: r.top, width: r.width, height: r.height,
                 inside: r.left >= box.left && r.right <= box.right && r.top >= box.top && r.bottom <= box.bottom,
                 in_view: r.top >= 0 && r.bottom <= innerHeight, after_active: r.top >= active.bottom,
                 before_footer: r.bottom <= footer.top, on_top: !!top && (top === line || line.contains(top)) };
    }""")
    assert place["width"] > 0 and place["height"] > 0, place
    assert place["inside"] and place["in_view"], f"inside the dialog, on the screen: {place}"
    assert place["after_active"] and place["before_footer"], f"where the limit would be: {place}"
    assert place["on_top"], f"nothing covers it: {place}"

    # Its words are painted: the box it takes looks otherwise with its text left unpainted.
    clip = {key: place[key] for key in ("x", "y", "width", "height")}
    painted = page.screenshot(clip=clip, animations="disabled")
    page.evaluate("""() => { const s = document.getElementById('edit-user-limit-unknown').style;
        s.setProperty('color', 'transparent', 'important');
        s.setProperty('-webkit-text-fill-color', 'transparent', 'important');
        s.setProperty('text-shadow', 'none', 'important'); }""")
    unpainted = page.screenshot(clip=clip, animations="disabled")
    page.evaluate("() => document.getElementById('edit-user-limit-unknown').removeAttribute('style')")
    assert painted != unpainted, "the line's words are drawn"

    assert page.evaluate("errors") == [] and failures == []


@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_opened_again_with_the_settings_read_the_limit_is_offered_and_the_line_is_not_drawn(page: Page, skin):
    dialog, failures = _open(page, skin)
    expect(page.locator("#edit-user-limit-unknown")).to_be_visible()
    page.evaluate("""() => { document.getElementById('edit-user-modal').classList.remove('active');
        answers['/settings'] = { deployment_profile: 'standard' };
        answers['/users/u1/storage'] = { allocated_bytes: 0, effective_quota_bytes: null }; }""")
    expect(dialog).to_be_hidden()
    page.evaluate("showEditUserModal('u1')")
    expect(dialog).to_be_visible()
    expect(page.locator("#edit-user-storage-quota")).to_be_visible()
    expect(page.locator("#edit-user-quota-mode")).to_be_visible()
    expect(page.locator("#edit-user-limit-unknown")).to_be_hidden()
    expect(dialog).to_have_accessible_description("")
    assert page.evaluate("document.getElementById('edit-user-limit-unknown').getBoundingClientRect().height") == 0
    assert page.evaluate("errors") == [] and failures == []
