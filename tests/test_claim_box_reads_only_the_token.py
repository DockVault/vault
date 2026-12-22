"""The box "Claim a share link" sends a share's token and nothing else that was pasted.

It sent the last part of whatever was pasted: for an address with something after a #, that part, which a browser
never sends to a server and which can hold a key; for any other address, somebody's token or a word of the path. The
page's own code runs here under Node (tests/js/whole_page.js); tests/test_ui_shared_tab.py pastes into the real box."""
import json
import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "Ab3_-" + "x" * 38
KEY = "1" + "K" * 48          # what a link carries after its #: a format digit and a key with its check
NOT_AN_ADDRESS = "This is not a share link or token. Check that you copied all of it. Nothing was sent."
NOT_A_SHARE = "This address is not a share link. Nothing was sent."
PUBLIC, NOTE, UPLOAD = (f"This is {what}. Open it in a new tab."
                        for what in ("a public link", "a link to a note", "an upload link"))


def _claim(*pasted):
    """What the box sent and said for each paste, in order."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    program = r"""
(async () => {
    const { document, print } = require('./tests/js/whole_page.js').load({});
    const sent = [], said = [], left = [];
    global.apiRequest = async (path, options) => { sent.push([path, JSON.parse(options.body)]); return {}; };
    global.showToast = (m, kind) => { said.push(kind + ': ' + m); };
    global.loadShared = async () => {};
    const box = document.getElementById('claim-link-input');
    for (const text of PASTED) { box.value = text; await claimShareLink(box.value); left.push(box.value); }
    print(JSON.stringify({ sent, said, left }));
    process.exit(0);
})().catch((e) => { process.stdout.write('FAILED ' + e.stack); process.exit(1); });
""".replace("PASTED", json.dumps(list(pasted)))
    done = subprocess.run([node, "-"], input=program, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("pasted", [
    TOKEN, f"  {TOKEN}\n", f"{TOKEN}#{KEY}", f"https://vault.example/?token={TOKEN}",
    f"https://vault.example/shared?from=mail&token={TOKEN}&x=1#{KEY}", f"vault.example/?token={TOKEN}",
    "https://vault.example/?token=" + TOKEN.replace("-", "%2D"),
], ids=["token", "spaces around it", "token and a part after #", "address", "address and a part after #",
        "address without https", "address with a coded character"])
def test_a_share_token_is_sent_alone(pasted):
    got = _claim(pasted)
    assert got == {"sent": [["/shares/claim", {"token": TOKEN}]], "said": ["success: Share claimed"], "left": [""]}


@pytest.mark.parametrize("pasted, said", [
    (f"https://vault.example/p/{TOKEN}#{KEY}", PUBLIC),
    (f"https://vault.example:8443/p/{TOKEN}", PUBLIC),
    (f"vault.example/p/{TOKEN}/?x=1#{KEY}", PUBLIC),
    (f"/p/{TOKEN}", PUBLIC),
    (f"https://vault.example/l/{TOKEN}", NOTE),
    (f"https://vault.example/u/{TOKEN}#{KEY}", UPLOAD),
    (f"https://vault.example/p/{TOKEN}?token={TOKEN}", PUBLIC),
    (f"https://vault.example/?invite={TOKEN}", NOT_A_SHARE),
    (f"https://vault.example/#reset={TOKEN}", NOT_A_SHARE),
    (f"https://vault.example/reset/{TOKEN}", NOT_A_SHARE),
    (f"https://vault.example/something/{TOKEN}", NOT_A_SHARE),
    ("https://vault.example/#shared", NOT_A_SHARE),
    ("https://example.com/u/ben", NOT_A_SHARE),
    ("https://vault.example/?token=short", NOT_A_SHARE),
    ("https://vault.example/?token=%zz", NOT_A_SHARE),
    (f"https://vault.example/?token={TOKEN}%23{KEY}", NOT_A_SHARE),
    (f"https://vault.example/?token={TOKEN}{KEY}", NOT_A_SHARE),
    (f"#{TOKEN}", NOT_AN_ADDRESS),
    (f"#{KEY}", NOT_AN_ADDRESS),
    (KEY, NOT_AN_ADDRESS),
    (TOKEN[:-1], NOT_AN_ADDRESS),
    (TOKEN + "x", NOT_AN_ADDRESS),
    ("my secret password", NOT_AN_ADDRESS),
])
def test_anything_else_is_named_and_nothing_is_sent(pasted, said):
    assert _claim(pasted) == {"sent": [], "said": ["error: " + said], "left": [pasted]}


def test_an_empty_box_asks_for_a_link():
    ask = "error: Paste a share link or token first"
    assert _claim("", "   ") == {"sent": [], "said": [ask, ask], "left": ["", "   "]}


def test_the_box_takes_every_token_the_server_makes():
    """The page knows a share's token by its form, so the form is the server's."""
    source = (ROOT / "app/api/api_server.py").read_text(encoding="utf-8")
    made = re.findall(r"^ +link_token = _secrets\.token_urlsafe\((\d+)\)", source, re.M)
    assert made == ["32"]
    tokens = [secrets.token_urlsafe(int(made[0])) for _ in range(300)]
    assert [body["token"] for _, body in _claim(*tokens)["sent"]] == tokens
