"""Why the case reader's page does not open a file sent in a chat (static/js/compliance.js chatFileNote).

The server words the reason for each file it does not open (app/core/case_chat_access.py): outside the case's dates,
outside the folders it covers, or not in a vault it covers. The page shows that reason beside the file's name and
size; a file with no reason (one that is no longer there) is plainly "Not opened". The page never claims the case
does not cover a copy when the case covers the vault and leaves the file out by its dates or folders.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import case_chat_access as cca  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
COMPLIANCE_JS = ROOT / "static" / "js" / "compliance.js"


def _lift(js: str, name: str) -> str:
    start = js.index("    function " + name + "(")
    return js[start:js.index("\n    }\n", start) + 7]


def test_the_case_reader_shows_why_a_chat_file_is_not_opened():
    node = shutil.which("node")
    assert node, "Node is required: the shipped page code must not be skipped"
    js = COMPLIANCE_JS.read_text(encoding="utf-8")
    cases = [
        {"file_id": "f1", "not_opened": None},
        {"file_id": None, "not_opened": cca.NOT_OPENED_DATES},
        {"file_id": None, "not_opened": cca.NOT_OPENED_FOLDERS},
        {"file_id": None, "not_opened": cca.NOT_OPENED_VAULT},
        {"file_id": None, "not_opened": None},
    ]
    script = (_lift(js, "chatFileNote") + "\nprocess.stdout.write(JSON.stringify("
              + json.dumps(cases) + ".map(chatFileNote)));\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == [
        "",
        " · Not opened: outside the case's dates",
        " · Not opened: outside the folders the case covers",
        " · Not opened: not in a vault the case covers",
        " · Not opened",
    ]
    # The message's file line is drawn with it.
    draw = js[js.index("        (m.files || []).forEach((f) => {"):]
    draw = draw[:draw.index("        });")]
    assert "sizeText(f.size) + chatFileNote(f)" in draw, draw
