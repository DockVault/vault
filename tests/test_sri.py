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


def test_no_shipped_file_has_the_marker_of_an_unfinished_merge_and_no_page_loads_a_script_twice():
    """A browser reads past such a line in a page, and runs what stood on both sides of it."""
    marker = re.compile(rb"^(?:<{7}|\|{7}|>{7})(?: |\r?$)", re.M)
    files = [p for d in ("app", "static", "scripts", "deploy") for p in (ROOT / d).rglob("*")
             if p.is_file() and "__pycache__" not in p.parts]
    assert len(files) > 200
    assert [str(p.relative_to(ROOT)) for p in files if marker.search(p.read_bytes())] == []
    for page in sri.pages():
        loaded = re.findall(r"<script\b[^>]*\bsrc=\"([^\"?]+)", page.read_text(encoding="utf-8"))
        assert sorted(loaded) == sorted(set(loaded)), page.name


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


# Every way HTML lets an attribute be written. The first regex-based reading of the pages saw only the first of these.
_WRITTEN = [
    '<script src="/static/js/a.js?v=1"{}></script>',
    "<script src='/static/js/a.js?v=1'{}></script>",
    "<script src=/static/js/a.js?v=1{}></script>",
    "<script defer src = '/static/js/a.js?v=1'{} data-x='>'></script>",
    '<SCRIPT TYPE=module SRC="/static/js/a.js"{}></SCRIPT>',
    '<script data-src="/static/js/b.js" title="a > b"\n        src="/static/js/a.js"{}\n        defer></script>',
    '<script src=" /static/js/a.js"{} src="/static/js/b.js"></script>',
    '<script src="/static/js/a.js&#63;v=1"{}></script>',
    '<script src="/static/js/a.js"{}/>',
]
_STYLED = [
    "<link rel=stylesheet href=/static/css/s.css?v=1{}>",
    "<link href='/static/css/s.css'{} rel='alternate stylesheet'>",
    "<LINK REL='StyleSheet' HREF='/static/css/s.css'{}/>",
]


@pytest.mark.parametrize("tag, file", [(t, "js/a.js") for t in _WRITTEN] + [(t, "css/s.css") for t in _STYLED])
def test_a_tag_is_seen_however_its_attributes_are_written(tree, tag, file):
    page = tree / "index.html"
    start = "<!doctype html>\r\n<p>é, then the tag</p>\r\n  "
    page.write_bytes((start + tag.format("") + "\n").encode("utf-8"))
    assert sri.check(tree) == [f"static/index.html: /static/{file}: integrity is missing (run: python scripts/sri.py)"]
    sri.write(tree)
    right = f' integrity="{_hash((tree / file).read_bytes())}"'
    assert page.read_bytes().decode("utf-8") == start + tag.format(right) + "\n"
    assert sri.check(tree) == []


@pytest.mark.parametrize("stale", ["integrity='sha384-old'", "integrity=sha384-old", 'INTEGRITY = "sha384-old"',
                                   "integrity", 'integrity=""'])
def test_a_stale_value_is_replaced_however_it_is_written(tree, stale):
    page = tree / "index.html"
    page.write_text(f"<script {stale} src='/static/js/a.js' defer></script>\n", encoding="utf-8", newline="")
    assert sri.check(tree) == ["static/index.html: /static/js/a.js: integrity is stale (run: python scripts/sri.py)"]
    sri.write(tree)
    right = f'integrity="{_hash((tree / "js" / "a.js").read_bytes())}"'
    assert page.read_text(encoding="utf-8") == f"<script {right} src='/static/js/a.js' defer></script>\n"


def test_a_right_value_is_left_as_it_is_written(tree):
    page = tree / "index.html"
    text = f"<script src='/static/js/a.js' integrity='{_hash((tree / 'js' / 'a.js').read_bytes())}'></script>\n"
    page.write_text(text, encoding="utf-8", newline="")
    assert sri.check(tree) == [] and sri.write(tree) == []
    assert page.read_text(encoding="utf-8") == text


def test_the_browser_reads_the_first_integrity_of_a_tag_and_so_does_the_tool(tree):
    page = tree / "index.html"
    right = _hash((tree / "js" / "a.js").read_bytes())
    page.write_text(f'<script src="/static/js/a.js" integrity="sha384-old" integrity="{right}"></script>\n',
                    encoding="utf-8")
    assert len(sri.check(tree)) == 1


def test_what_is_not_a_tag_of_the_page_is_not_touched(tree):
    page = tree / "index.html"
    text = ('<!-- <script src="/static/js/gone.js"></script> -->\n'
            '<script>var t = \'<script src="/static/js/gone.js">\';</script>\n'
            '<link rel="preload" as="script" href="/static/js/gone.js">\n'
            '<script data-src="/static/js/gone.js"></script>\n')
    page.write_text(text, encoding="utf-8", newline="")
    assert sri.check(tree) == [] and sri.write(tree) == []
    assert page.read_text(encoding="utf-8") == text


def test_every_page_in_the_static_tree_is_checked(tree):
    (tree / "more").mkdir()
    (tree / "more" / "deep.html").write_text("<script src='/static/js/a.js'></script>\n", encoding="utf-8")
    sri_lines = sri.check(tree)
    assert "static/more/deep.html: /static/js/a.js: integrity is missing (run: python scripts/sri.py)" in sri_lines
    assert "more/deep.html" in sri.write(tree) and sri.check(tree) == []
