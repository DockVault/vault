"""A dialog a script makes is made by Dialogs.build (static/js/dialogs.js), which gives it a header with a named X, a
body and a footer. The box alone has no padding, so one made by hand with its text straight in it touches the edges.

The files below still make theirs by hand; a file leaves the list when it is moved, and none is added."""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

JS = Path(__file__).resolve().parents[1] / "static" / "js"
NOT_MOVED_YET = {"account-pages.js", "app.js", "chat-picker.js", "chat.js", "compliance.js", "profile-photo.js", "push.js"}
MADE = re.compile(r"""(class="modal-content|(?:el|_el|h|node)\([^)]*['"]modal-content|className = ['"]modal-content)""")


def test_only_the_builder_makes_a_dialogs_box():
    by_hand = {p.name for p in JS.glob("*.js") if MADE.search(p.read_text(encoding="utf-8"))} - {"dialogs.js"}
    assert by_hand == NOT_MOVED_YET, "make a dialog with Dialogs.build; take a file off the list once it is moved"


def test_the_rooms_and_the_two_one_time_dialogs_are_made_by_the_builder():
    rooms = (JS / "rooms.js").read_text(encoding="utf-8")
    assert "modal-content" not in rooms and rooms.count("Dialogs.build({") == 4
    link = rooms[rooms.index("function showLink("):]
    link = link[:link.index("\n    }\n")]                        # an invitation's link, told once
    assert "Dialogs.build({" in link and "once: true" in link and "dialog.saved()" in link
    app = (JS / "app.js").read_text(encoding="utf-8")
    for name in ("showTempCredsModal", "_showResetLinkModal"):
        body = app[app.index(f"function {name}("):]
        body = body[:body.index("\n}\n")]
        assert "Dialogs.build({" in body and "once: true" in body and "dialog.saved();" in body, name
