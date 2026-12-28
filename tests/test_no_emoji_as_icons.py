"""The page draws its icons itself (static/index.html, static/js, static/css): an emoji looks different on every
system, has its own colours in both themes, and is read out by a screen reader ("envelope Send test")."""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

STATIC = Path(__file__).resolve().parents[1] / "static"
# The pictures. Not the plain signs a font draws in the colour of the text: a tick, a cross, a star, a warning sign.
EMOJI = re.compile("[\U0001F300-\U0001FAFF⛔✅]")
ITS_JOB = {"chat-emoji.js", "chat.js"}                     # where people choose one for a message


def test_no_picture_of_the_page_is_an_emoji():
    pages = [*STATIC.glob("*.html"), *STATIC.glob("js/*.js"), *STATIC.glob("css/*.css")]
    found = [f"{path.name}:{at}" for path in pages
             if path.name not in ITS_JOB
             for at, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
             if EMOJI.search(line) and "console." not in line and not line.strip().startswith(("//", "*", "/*"))]
    assert found == []
