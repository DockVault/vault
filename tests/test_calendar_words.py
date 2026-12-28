"""What the calendar's pages say to people: in their words, and not in those of the program. Who can read an event is
said by naming the people ("Administrators can read it"). Offline, over the scripts' own texts."""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

SCRIPTS = sorted((Path(__file__).resolve().parents[1] / "static/js").glob("calendar*.js"))
INSIDES = re.compile(r"\b(servers?|encrypt\w*|decrypt\w*|plaintext|ciphertext|keys?|revision|sealed|wrapped)\b", re.I)
# The arrow keys are something a person has in their hands; "Encryption key" is how the account menu names the place
# where one's own security code stands.
KNOWN = re.compile(r"\"Encryption key\"|arrow keys", re.I)
A_TEXT = re.compile(r"'((?:[^'\\\n]|\\.)*)'|`((?:[^`\\]|\\.)*)`")


def _texts(source):
    """The strings of a script that are words for somebody: with a space in them, and neither a class nor a path."""
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    source = "\n".join(re.sub(r"(^|\s)//.*$", "", line) for line in source.split("\n"))
    for one in A_TEXT.finditer(source):
        text = re.sub(r"\$\{[^}]*\}", "", one.group(1) or one.group(2) or "")
        if re.search(r"[A-Za-z] [a-z]", text) and not re.search(r"\b(btn|cal|is|modal)-|[\[\]#=]", text):
            yield text


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda path: path.name)
def test_nobody_reads_of_servers_keys_and_encryption(path):
    said = [text for text in _texts(path.read_text(encoding="utf-8")) if INSIDES.search(KNOWN.sub("", text))]
    assert not said


def test_what_is_named_has_one_name_and_a_place_that_exists():
    """The window that makes it says "recovery file". One's own security code stands under "Encryption key" in the
    account menu, and nowhere under "Your account"."""
    said = " ".join(text for path in SCRIPTS for text in _texts(path.read_text(encoding="utf-8")))
    assert not re.findall(r"recovery key|fingerprint|Your account\b|\b[Nn]umber (?:is|than|of each|it came)", said)
    assert "recovery file" in said and "Security code: " in said
    page = (SCRIPTS[0].parents[1] / "index.html").read_text(encoding="utf-8")
    menu = page[page.index('id="encryption-key-btn"'):]
    assert "<span>Encryption key</span>" in menu[:menu.index("</button>")]
    assert "label.textContent = 'Security code: ';" in (SCRIPTS[0].parent / "app.js").read_text(encoding="utf-8")


def test_the_look_finds_such_words():
    """Its control: a text of each spelling is found, a class and a comment are not."""
    found = list(_texts("a('The server can read it'); // the 'server said it'\nb(`your ${n} keys are here`);\n"
                        "/* 'the key is here' */ c('btn btn-key a server');"))
    assert found == ["The server can read it", "your  keys are here"]
    assert len(SCRIPTS) >= 10 and sum(len(list(_texts(p.read_text(encoding="utf-8")))) for p in SCRIPTS) > 200
