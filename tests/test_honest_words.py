"""The interface and the code say what is true today.

Three promises had outlived what was built. The share dialog's "view only" option said recipients could preview
but not download while the preview read through the download path, so a view-only recipient could open nothing;
the preview route has since made viewing true again. The words now say that a preview sends the file to the
recipient's browser, which can keep a copy: view-only removes the Download button, it does not stop a copy. The log
access page listed two log components with a "coming soon" badge that the server cannot serve, and a help text
said allow-lists were "managed via the API for now". The security monitor's docstring promised email and webhook
delivery of alerts, which does not exist.
"""
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


def _read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def test_the_view_only_option_says_what_a_recipient_can_do():
    """With the preview route a view-only recipient can view in the browser; the option says so, and
    says what a preview cannot stop."""
    html = _read("static/index.html")
    assert "recipients see the item's name and size" not in html
    assert "View only (recipients can view files in the browser, with no Download button)" in html
    assert "so it cannot stop them keeping a copy" in html
    # Nothing says a viewable view-only share stops a copy or a download.
    for page in (html, _read("static/js/app.js")):
        assert "stop saving" not in page and "still cannot download" not in page
        assert "browser but not download them" not in page
        assert "(no download)" not in page and "in the browser, no download)" not in page
    assert "<span>Allow view-only shares (no Download button)</span>" in html
    # The words the dialog sets for the chosen tag (static/js/app.js) are the same as the page's own.
    label = _read("static/js/app.js").split("function _shareViewOnlyLabel(t) {", 1)[1].split("\n}\n", 1)[0]
    # The viewable words go with a tag whose recipients view files, never the other way round.
    assert "const views = !!(t && t.view_only_preview);" in label
    assert ("if (text) text.textContent = views\n"
            "        ? 'View only (recipients can view files in the browser, with no Download button)'\n"
            "        : 'View only (recipients see names and sizes; they cannot open or download)';") in label
    assert ('if (help) help.textContent = views\n'
            '        ? "A preview sends the file to their browser') in label
    assert "? 'View only (recipients can view files in the browser, with no Download button)'" in label
    assert ('? "A preview sends the file to their browser to show it, so it cannot stop them keeping a copy (from the '
            "browser's own viewer, or a screenshot). It removes the Download button, and each preview spends their "
            'preview allowance, counted apart from downloads."') in label
    assert ">A preview sends the file to their browser to show it, so it cannot stop them keeping a copy" in html
    assert "' View only (preview in the browser, no Download button)'" in _read("static/js/app.js")


def test_the_seeded_confidential_tag_says_what_a_recipient_can_do():
    src = _read("app/api/api_server.py")
    assert "recipients can read but not download" not in src
    assert "recipients can view the files in the browser, with no Download button." in src


def test_the_view_only_test_describes_the_behaviour_it_tests():
    doc = _read("tests/test_api_share_viewonly.py").split('"""')[1]
    assert "preview route" in doc and "cannot download" in doc


def test_log_access_offers_only_what_the_deployment_serves():
    js = _read("static/js/app.js")
    assert "coming soon" not in js
    assert ".filter(c => serveable.includes(c))" in js


def test_no_text_on_the_page_defers_to_the_api_for_now():
    html = _read("static/index.html")
    assert "managed via the API for now" not in html
    assert "set through the tag's API, not on this page" in html


def test_the_security_monitor_promises_no_delivery_it_lacks():
    src = _read("app/services/security_monitor.py")
    doc = src.split('"""')[1]
    assert "Email notifications" not in doc and "Webhook notifications" not in doc
    assert "no email or webhook delivery" in doc
    assert "TODO: Send email" not in src and "TODO: Send webhook" not in src


def test_view_only_says_what_the_chosen_tag_gives():
    """A view-only share shows its recipient names and sizes alone unless its tag lets view-only recipients view
    files; the share dialog says which, and the tag editor carries the switch."""
    js = _read("static/js/app.js")
    html = _read("static/index.html")
    assert "View only (recipients see names and sizes; they cannot open or download)" in js
    assert "View-only recipients may view files in the browser (no Download button)" in html
    assert "A preview sends the file to the recipient's browser, which can keep a copy." in html


def test_every_place_a_view_only_share_is_named_says_what_it_gives():
    """The maker's card and the administrator's tag list say whether view-only recipients view files; the share
    dialog says what names-only recipients do see; a names-only recipient's file list offers no preview."""
    js = _read("static/js/app.js")
    assert "sh.view_only_preview\n        ? 'View only (preview in the browser, no Download button)' : 'View only (names and sizes only)'" in js
    assert "'view-only: viewable' : 'view-only: names and sizes'" in js
    assert "Recipients see the shared files' names, sizes, types and dates; they cannot open or download them." in js
    assert "and nothing more." not in js.split("function _shareViewOnlyLabel", 1)[1].split("\n}\n", 1)[0]
    name = js.split("function _fileNameEl(", 1)[1].split("\n}\n", 1)[0]        # the name in a row, and in a tile
    assert "el.title = _fileOpenTitle();" in name and js.count("= _fileNameEl(item, ") == 2
    title = js.split("function _fileOpenTitle(", 1)[1].split("\n}\n", 1)[0]
    assert "viaShareNoPreview() ?" in title and js.count("'Click to preview'") == title.count("'Click to preview'") == 1
    assert "viaShareNoPreview() ? `About file ${item.name}` : `Preview file ${item.name}`" in js


def test_no_comment_says_every_view_only_recipient_previews():
    """The preview is open to a view-only recipient only when the share lets view-only recipients view files."""
    js = _read("static/js/app.js")
    assert "may preview and nothing more" not in js
    assert "open to a view-only\n    // share's recipient; otherwise" not in js
    assert "open to a view-only\n        // share's recipient; otherwise" not in js
    assert "share's recipient when the share lets view-only recipients view files" in js
    for rel in ("app/core/models.py", "app/api/api_server.py"):
        assert "off when its maker was told names and sizes" in _read(rel), rel
