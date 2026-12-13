"""The vault's own pages load each script and stylesheet with the integrity of the file they load (scripts/sri.py):
the browser runs a script, or applies a stylesheet, only when its bytes have that SHA-384, so a file changed on the
way or by the server for the browser's own load does not run. A hash goes stale with every edit; the first test here
fails, naming the page, the file and the command that writes it again.
"""
import base64
import hashlib
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "scripts" / "sri.py"
_spec = importlib.util.spec_from_file_location("sri_tool", TOOL)
sri = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sri)


def _hash(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()


def test_every_page_carries_the_integrity_of_each_file_it_loads():
    problems = sri.check()
    assert problems == [], "\n".join(problems)


def test_every_own_script_and_stylesheet_tag_of_the_shipped_pages_has_an_integrity():
    """Read the other way: every <script src="/static/..."> and stylesheet link of every page, its integrity the
    SHA-384 of the file, and the cache-buster where it was."""
    seen = 0
    for page in sri.pages():
        text = page.read_text(encoding="utf-8")
        for tag in re.findall(r"<script\b[^>]*\bsrc=\"/static/[^>]*>|<link\b[^>]*rel=\"stylesheet\"[^>]*>", text):
            address = re.search(r'(?:src|href)="(/static/[^"?]+)', tag).group(1)
            assert f'integrity="{_hash((ROOT / address.lstrip("/")).read_bytes())}"' in tag, (page.name, tag)
            seen += 1
    assert seen >= 60
    index = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    assert re.search(r'<script src="/static/js/app\.js\?v=\d{8}[a-z]" integrity="sha384-[A-Za-z0-9+/]+={0,2}">'
                     r"</script>", index)


@pytest.fixture
def tree(tmp_path):
    static = tmp_path / "static"
    (static / "js").mkdir(parents=True)
    (static / "css").mkdir()
    (static / "js" / "a.js").write_bytes(b"var a = 1;\n")
    (static / "js" / "b.js").write_bytes(b"var b = 2;\n")
    (static / "css" / "s.css").write_bytes(b"body{}\n")
    page = (b'<!doctype html>\r\n<link rel="icon" href="/static/i.png">\r\n'
            b'<link rel="stylesheet" href="/static/css/s.css?v=20270101a" id="skin">\r\n'
            b'<script src="/static/js/a.js?v=20270101a"></script>\r\n'
            b'<script src="/static/js/b.js?v=1" integrity="sha384-stale" defer></script>\r\n'
            b'<script src="https://elsewhere.example/x.js"></script>\r\n<script>inline()</script>\r\n')
    (static / "index.html").write_bytes(page)
    return static


def test_the_tool_adds_a_missing_hash_replaces_a_stale_one_and_changes_nothing_else(tree):
    problems = sri.check(tree)
    assert problems == [
        "static/index.html: /static/css/s.css: integrity is missing (run: python scripts/sri.py)",
        "static/index.html: /static/js/a.js: integrity is missing (run: python scripts/sri.py)",
        "static/index.html: /static/js/b.js: integrity is stale (run: python scripts/sri.py)"]
    assert sri.write(tree) == ["index.html"]
    css, a, b = (_hash((tree / p).read_bytes()) for p in ("css/s.css", "js/a.js", "js/b.js"))
    assert (tree / "index.html").read_bytes() == (
        b'<!doctype html>\r\n<link rel="icon" href="/static/i.png">\r\n'
        b'<link rel="stylesheet" href="/static/css/s.css?v=20270101a" integrity="' + css.encode() + b'" id="skin">\r\n'
        b'<script src="/static/js/a.js?v=20270101a" integrity="' + a.encode() + b'"></script>\r\n'
        b'<script src="/static/js/b.js?v=1" integrity="' + b.encode() + b'" defer></script>\r\n'
        b'<script src="https://elsewhere.example/x.js"></script>\r\n<script>inline()</script>\r\n')
    assert sri.check(tree) == [] and sri.write(tree) == []                 # once is enough


def test_an_edit_of_a_file_makes_its_hash_stale_until_the_tool_runs_again(tree):
    sri.write(tree)
    (tree / "js" / "a.js").write_bytes(b"var a = 3;\n")
    assert sri.check(tree) == ["static/index.html: /static/js/a.js: integrity is stale (run: python scripts/sri.py)"]
    sri.write(tree)
    assert sri.check(tree) == []


def test_after_a_merge_that_added_a_tag_and_kept_one_sides_hash_one_run_puts_it_right(tree):
    """A merge of two branches: one added a script, the other changed a file whose hash the merge kept from the
    first side. One run writes both, and the check is clean."""
    sri.write(tree)
    (tree / "js" / "c.js").write_bytes(b"var c = 4;\n")
    (tree / "js" / "b.js").write_bytes(b"var b = 5;\n")
    page = tree / "index.html"
    page.write_bytes(page.read_bytes() + b'<script src="/static/js/c.js?v=20270102a"></script>\r\n')
    assert len(sri.check(tree)) == 2
    sri.write(tree)
    assert sri.check(tree) == []


def test_a_file_a_page_loads_that_is_not_there_stops_the_tool(tree):
    page = tree / "index.html"
    page.write_bytes(page.read_bytes() + b'<script src="/static/js/gone.js"></script>\n')
    with pytest.raises(FileNotFoundError, match="/static/js/gone.js"):
        sri.check(tree)


def test_the_command_checks_and_writes(tree):
    run = [sys.executable, str(TOOL), "--static", str(tree)]
    checked = subprocess.run(run + ["--check"], capture_output=True, text=True)
    assert checked.returncode == 1 and "integrity is missing (run: python scripts/sri.py)" in checked.stdout
    written = subprocess.run(run, capture_output=True, text=True)
    assert written.returncode == 0 and written.stdout == "static/index.html: integrity updated\n"
    assert subprocess.run(run + ["--check"], capture_output=True, text=True).returncode == 0
