"""Counts have the word that fits them, and a tag is described in words (static/js/app.js).

"1 recipients", "3 link(s), 2 active" and "lifetime max 10080m (default 1440m) · recipients ∞" were what people read.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

APP = (Path(__file__).resolve().parents[1] / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _function(name):
    start = APP.index(f"function {name}(")
    return APP[start:APP.index("\n}\n", start) + 3]


def test_no_sentence_of_the_app_leaves_the_plural_to_its_reader():
    words = "link credential member person user recipient vault view download grant session file item"
    lines = [line.strip() for line in APP.splitlines()
             if re.search(rf"\b(?:{words.replace(' ', '|')})\(s\)", line) and not line.strip().startswith("//")]
    assert [line for line in lines if "console." not in line] == []


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_a_count_a_time_and_what_a_tag_asks_are_said_in_words():
    said = subprocess.run(["node", "-e", "".join(map(_function, ("howMany", "howLong", "_tagAsks"))) + """
        const tag = { min_token_len: 22, max_ttl_hours: null, require_secret: 'none' };
        const ask = (t, uses) => _tagAsks({ ...tag, ...t }, uses);
        console.log(JSON.stringify([
            [0, 1, 2, 1204].map((n) => howMany(n, 'link')),
            howMany(1, 'person', 'people'), howMany(3, 'person', 'people'),
            [10080, 1440, 2160, 60, 90, 1].map(howLong),
            ask({ max_ttl_hours: 1440, require_secret: 'pin' }, 'up to ' + howMany(3, 'view')),
            ask({ require_secret: 'password' }), ask({}, 'any number of downloads')]));
    """], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert said.returncode == 0, said.stderr
    links, one, three, times, pin, password, nothing = json.loads(said.stdout)
    assert [n.replace(",", "").replace(".", "") for n in links] == ["0 links", "1 link", "2 links", "1204 links"]
    assert (one, three) == ("1 person", "3 people")
    assert times == ["7 days", "1 day", "36 hours", "1 hour", "90 minutes", "1 minute"]
    asks, end = "This type asks for a link of at least 22 characters", ". You can only make it stricter."
    assert pin == asks + " and a PIN. It works for up to 60 days and up to 3 views" + end
    assert password == asks + " and a password. It works for as long as you choose" + end
    assert nothing == asks + ". It works for as long as you choose and any number of downloads" + end
