"""The interface and the code say what is true today.

Three promises had outlived what was built. The share dialog's "view only" option said recipients could preview
but not download while the preview read through the download path, so a view-only recipient could open nothing;
the preview route has since made viewing true again. The words now say that the recipient can still keep a copy of
what they see: view-only removes the Download button, it does not stop a copy. The log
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
    assert "They can still keep a copy of what they see" in html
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
            '        ? "They can still keep a copy of what they see') in label
    assert "? 'View only (recipients can view files in the browser, with no Download button)'" in label
    assert ('? "They can still keep a copy of what they see, such as a screenshot. Previews are counted apart from '
            'downloads."') in label
    assert ">They can still keep a copy of what they see, such as a screenshot. " in html
    assert "' View only (preview in the browser, no Download button)'" in _read("static/js/app.js")


def test_the_seeded_confidential_tag_says_what_a_recipient_can_do():
    src = _read("app/api/api_server.py")
    assert "recipients can read but not download" not in src
    assert "recipients can view the files in the browser, with no Download button." in src


def test_deleting_a_message_for_oneself_says_that_the_others_still_read_it():
    js = _read("static/js/chat.js")
    assert "For me: the others can still read it." in js
    assert "'Delete for me'" in js and "'Delete for everyone'" in js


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
    assert "'view only shows the file' : 'view only shows names and sizes'" in js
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


def test_an_upload_links_vault_is_not_said_to_be_closed_to_administrators():
    """It is a standard vault, and of those the page says that administrators could open the files."""
    html = _read("static/index.html")
    assert "Standard: administrators could open them too." in html
    assert "only you can open" not in html
    assert "They arrive in a new vault of yours, and administrators could open them too." in html
    made = _read("app/api/api_server.py").split("def create_receiver(", 1)[1].split("\n@app.", 1)[0]
    assert 'vault_type="standard"' in made


def test_a_vault_passwords_help_says_what_sftp_needs():
    """Over SFTP a vault with a password shows only to a temporary credential made with that password."""
    html = _read("static/index.html")
    assert "SFTP does not ask for it" not in html and "does not restrict SFTP" not in html
    assert "SFTP needs a temporary credential made with it" in html
    assert _read("app/sftp/sftp_server.py").count("not self._vault_password_proven(user, ") >= 3


def test_the_switch_for_more_credentials_says_whom_it_lets_in():
    assert "Leave this off unless its holder may give other people access too." in _read("static/index.html")
