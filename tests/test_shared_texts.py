"""The tests that read a large source file of the vault share one copy of its text (tests/_shared_texts.py)."""
import os
from pathlib import Path

import pytest

from _shared_texts import LEAST, SharedTexts

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


def _written(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


@pytest.fixture
def root(tmp_path):
    return tmp_path / "vault"


def test_two_test_files_that_read_app_js_hold_one_text(monkeypatch):
    app_js = ROOT / "static" / "js" / "app.js"
    text = app_js.read_text(encoding="utf-8")
    monkeypatch.chdir(ROOT)
    assert Path("static/js/app.js").read_text(encoding="utf-8") is text
    assert text == app_js.read_bytes().decode("utf-8").replace("\r\n", "\n")


def test_a_changed_file_is_read_again(root):
    shared, source = SharedTexts(root), _written(root / "a.js", "a" * LEAST)
    first = shared.read(source, "utf-8")
    assert shared.read(source, "utf-8") is first
    before = source.stat()
    # The same length, so only the time tells; then another length at the old time.
    _written(source, "b" * LEAST)
    os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000))
    assert shared.read(source, "utf-8") == "b" * LEAST
    _written(source, "c" * (LEAST + 1))
    os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000))
    assert shared.read(source, "utf-8") == "c" * (LEAST + 1)
    source.unlink()
    with pytest.raises(FileNotFoundError):
        shared.read(source, "utf-8")


def test_each_way_to_read_a_file_has_its_own_text(root):
    shared, source = SharedTexts(root), _written(root / "a.js", "\u00e9\r\n" * LEAST)
    assert shared.read(source, "utf-8")[:2] == "\u00e9\n"
    assert shared.read(source, "latin-1")[:3] == "\u00c3\u00a9\n"
    assert shared.read(source, "utf-8", newline="")[:3] == "\u00e9\r\n"
    assert shared.read(source, "ascii", "ignore")[:1] == "\n"
    with pytest.raises(UnicodeDecodeError):
        shared.read(source, "ascii")


def test_a_small_file_and_one_outside_the_tree_are_not_kept(root, tmp_path):
    shared = SharedTexts(root)
    small = _written(root / "small.js", "a" * (LEAST - 1))
    # Beside the root, with a name that begins like it.
    outside = _written(tmp_path / "vault-other" / "a.js", "a" * LEAST)
    for source in (small, outside):
        assert shared.read(source, "utf-8") == shared.read(source, "utf-8")
        assert shared.read(source, "utf-8") is not shared.read(source, "utf-8")
    assert shared._kept == {}
