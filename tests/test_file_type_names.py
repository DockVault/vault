"""The Files list names a file's type and picks its icon from its extension, and only from the lists' own entries.

A file named x.constructor or x.__proto__ found what every object inherits in those lists: its Type column showed
the text of a built-in function, its icon pointed at a symbol of that name, and sorting the list by Type threw. The
shipped functions run under Node, lifted out of static/js/app.js verbatim.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _block(head: str, end: str) -> str:
    start = APP.index(head)
    return APP[start:APP.index(end, start) + len(end)]


LIFTED = _block("function friendlyFileType(item) {", "\n}\n") + _block("function getFileIcon(filename) {", "\n}\n")
NAMES = ["report.pdf", "song.MP3", "x.constructor", "y.__proto__", "notes", "archive.tar.gz", "a.xyz"]


def test_a_name_that_names_an_inherited_member_is_a_file_like_any_other():
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    body = ("const iconSvg = (name) => name;\n" + LIFTED + "process.stdout.write(JSON.stringify("
            + json.dumps(NAMES) + ".map((n) => [friendlyFileType({ type: 'file', name: n }), getFileIcon(n)])));")
    done = subprocess.run([node, "-"], input=body, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    out = dict(zip(NAMES, json.loads(done.stdout)))
    assert out == {
        "report.pdf": ["PDF", "file-text"], "song.MP3": ["Audio", "music"],
        # Longer than five letters: the type is "File"; no icon of its own.
        "x.constructor": ["File", "file"], "y.__proto__": ["File", "file"],
        "notes": ["File", "file"], "archive.tar.gz": ["Archive", "archive"], "a.xyz": ["XYZ", "file"],
    }, out
