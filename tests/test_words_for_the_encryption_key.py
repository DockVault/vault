"""What the page calls a person's encryption key and the things around it, read from the files it is made of.

A sentence that sends somebody to a place has to name the place as it is written there: "Encryption key" is a row of the
account menu, beside "Your account" and not in it. That the way it names leads there is
tests/test_ui_key_set_up_window.py's.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLACE = "in the account menu at the top right"


def _sentences(path: Path) -> str:
    """The file without its comments, a text that is put together over several lines in one piece."""
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".js":
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        text = re.sub(r"^\s*//.*$", "", text, flags=re.M)
        return re.sub(r"(['\"`])\s*\+\s*(['\"`])", "", text)
    if path.suffix == ".py":
        return re.sub(r"\"\s*\n\s*\"", "", text)
    return re.sub(r"\s+", " ", re.sub(r"<!--.*?-->", "", text, flags=re.S))


def _shown() -> dict:
    files = [*(ROOT / "static" / "js").glob("*.js"), ROOT / "static" / "index.html", *(ROOT / "app").rglob("*.py")]
    return {path.relative_to(ROOT).as_posix(): _sentences(path) for path in files}


def test_the_way_to_the_encryption_key_is_the_one_there_is():
    """(mutation: "under Your account, Encryption key" in one of them -> red.)"""
    shown = _shown()
    wrong = [name for name, text in shown.items()
             if re.search(r"under your account,? (under )?\W*encryption key|encryption key\W* under your account", text,
                          flags=re.I)]
    assert wrong == []
    named = {name: len(re.findall(PLACE, text)) for name, text in shown.items() if PLACE in text}
    assert set(named) >= {"static/js/app.js", "static/js/key-set-up.js", "static/js/key-window.js",
                          "static/js/zk-hybrid-page.js"}, named
