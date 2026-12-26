"""The vault's own pages load each file with its address carrying the file's checksum (``?h=<16 hex>``) and, for a
script or stylesheet, the file's integrity (scripts/sri.py). The browser runs a script, or applies a stylesheet, only
when its bytes have that SHA-384, and the static mount may keep a file for a year under its true-checksum address.
A checksum is written inside-out: a page's ``?h`` for a stylesheet is of the stylesheet after its own fonts carry
theirs. An address or a hash goes stale with an edit; sri.py writes them again, and these tests fail naming the file.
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


def _h16(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()[:16]


# --- the shipped tree -------------------------------------------------------------------------------------------

def test_every_page_carries_the_integrity_and_address_of_each_file_it_loads():
    """The single gate on the shipped pages: while sri._STRICT is off a page may still be on the dated ?v=, but an
    integrity, and a ?h that is present, must be right. The commit that swaps the pages to ?h turns _STRICT on."""
    problems = sri.check()
    assert problems == [], "\n".join(problems)


def test_the_shipped_pages_are_on_the_one_address_form():
    """The one place that says which address form the pages carry. During the swap to ?h this is the file to change;
    every other test reads the form through tests/_page_files.py, which takes either."""
    index = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    if sri._STRICT:
        assert re.search(r'<script src="/static/js/app\.js\?h=[0-9a-f]{16}" integrity="sha384-[^"]+"></script>', index)
    else:
        assert re.search(r'<script src="/static/js/app\.js\?v=\d{8}[a-z]" integrity="sha384-[^"]+"></script>', index)


def test_every_own_script_and_stylesheet_tag_of_the_shipped_pages_has_an_integrity():
    seen = 0
    for page in sri.pages():
        text = page.read_text(encoding="utf-8")
        for tag in re.findall(r"<script\b[^>]*\bsrc=\"/static/[^>]*>|<link\b[^>]*rel=\"stylesheet\"[^>]*>", text):
            address = re.search(r'(?:src|href)="(/static/[^"?#]+)', tag).group(1)
            assert f'integrity="{_hash((ROOT / address.lstrip("/")).read_bytes())}"' in tag, (page.name, tag)
            seen += 1
    assert seen >= 60


def test_no_shipped_file_has_the_marker_of_an_unfinished_merge_and_no_page_loads_a_script_twice():
    """A browser reads past such a line in a page, and runs what stood on both sides of it."""
    marker = re.compile(rb"^(?:<{7}|\|{7}|>{7})(?: |\r?$)", re.M)
    files = [p for d in ("app", "static", "scripts", "deploy") for p in (ROOT / d).rglob("*")
             if p.is_file() and "__pycache__" not in p.parts]
    assert len(files) > 200
    assert [str(p.relative_to(ROOT)) for p in files if marker.search(p.read_bytes())] == []
    for page in sri.pages():
        loaded = re.findall(r"<script\b[^>]*\bsrc=\"([^\"?#]+)", page.read_text(encoding="utf-8"))
        assert sorted(loaded) == sorted(set(loaded)), page.name


# --- a synthetic tree -------------------------------------------------------------------------------------------

@pytest.fixture
def tree(tmp_path):
    static = tmp_path / "static"
    (static / "js").mkdir(parents=True)
    (static / "css").mkdir()
    (static / "assets").mkdir()
    (static / "js" / "a.js").write_bytes(b"var a = 1;\n")
    (static / "js" / "b.js").write_bytes(b"var b = 2;\n")
    (static / "css" / "s.css").write_bytes(b"body{}\n")
    (static / "assets" / "logo.png").write_bytes(b"PNG-BYTES")
    page = (b'<!doctype html>\r\n<link rel="icon" href="/static/assets/logo.png?v=1">\r\n'
            b'<link rel="stylesheet" href="/static/css/s.css?v=20270101a" id="skin">\r\n'
            b'<script src="/static/js/a.js?v=20270101a"></script>\r\n'
            b'<script src="/static/js/b.js?v=1" integrity="sha384-stale" defer></script>\r\n'
            b'<img src="/static/assets/logo.png">\r\n'
            b'<script src="https://elsewhere.example/x.js"></script>\r\n<script>inline()</script>\r\n')
    (static / "index.html").write_bytes(page)
    return static


def test_the_tool_writes_address_and_integrity_and_changes_nothing_else(tree):
    """A full run, read byte for byte: ?h on every address (the icon and the picture too, with no integrity on
    those), and the integrity on the script and stylesheet tags, the query taking the place of the old ?v=."""
    assert sri.write(tree) == ["index.html"]
    logo = (tree / "assets" / "logo.png").read_bytes()
    s = (tree / "css" / "s.css").read_bytes()
    a, b = (tree / "js" / "a.js").read_bytes(), (tree / "js" / "b.js").read_bytes()
    assert (tree / "index.html").read_bytes() == (
        b'<!doctype html>\r\n<link rel="icon" href="/static/assets/logo.png?h=' + _h16(logo).encode() + b'">\r\n'
        b'<link rel="stylesheet" href="/static/css/s.css?h=' + _h16(s).encode() + b'" integrity="'
        + _hash(s).encode() + b'" id="skin">\r\n'
        b'<script src="/static/js/a.js?h=' + _h16(a).encode() + b'" integrity="' + _hash(a).encode() + b'"></script>\r\n'
        b'<script src="/static/js/b.js?h=' + _h16(b).encode() + b'" integrity="' + _hash(b).encode()
        + b'" defer></script>\r\n'
        b'<img src="/static/assets/logo.png?h=' + _h16(logo).encode() + b'">\r\n'
        b'<script src="https://elsewhere.example/x.js"></script>\r\n<script>inline()</script>\r\n')
    assert sri.check(tree, strict=True) == [] and sri.write(tree) == []     # right, and a second run changes nothing


def test_the_page_h_for_a_stylesheet_is_of_the_stylesheet_after_its_font_carries_one(tree):
    """Inside-out: a page's ?h for a stylesheet is of the stylesheet once its own font carries a ?h, so a change of
    the font moves the stylesheet's checksum, which moves the page's."""
    (tree / "assets" / "fonts").mkdir(parents=True)
    (tree / "assets" / "fonts" / "f.woff2").write_bytes(b"FONT-BYTES")
    (tree / "css" / "t.css").write_bytes(
        b"@font-face{font-family:'X';src:url('/static/assets/fonts/f.woff2') format('woff2');}\n")
    (tree / "styled.html").write_bytes(b'<link rel="stylesheet" href="/static/css/t.css?v=1">\n')
    assert sorted(sri.write(tree)) == ["css/t.css", "index.html", "styled.html"]
    css = (tree / "css" / "t.css").read_bytes()
    assert b"/static/assets/fonts/f.woff2?h=" + _h16((tree / "assets" / "fonts" / "f.woff2").read_bytes()).encode() in css
    styled = (tree / "styled.html").read_bytes()
    first = re.search(rb'/static/css/t\.css\?h=([0-9a-f]{16})', styled).group(1)
    assert first == _h16(css).encode()
    assert _hash(css).encode() in styled                                    # the integrity is of the finished css too
    (tree / "assets" / "fonts" / "f.woff2").write_bytes(b"A-DIFFERENT-FONT-NOW")
    assert any("f.woff2" in p for p in sri.check(tree, strict=True))        # the font's ?h in t.css is now stale
    sri.write(tree)
    second = re.search(rb'/static/css/t\.css\?h=([0-9a-f]{16})', (tree / "styled.html").read_bytes()).group(1)
    assert second != first and sri.check(tree, strict=True) == []


def test_running_the_tool_twice_changes_nothing_and_a_mixed_page_is_put_right(tree):
    """A page with some addresses already on ?h and some still on ?v= is made whole in one run."""
    a = (tree / "js" / "a.js").read_bytes()
    (tree / "mixed.html").write_bytes(
        b'<script src="/static/js/a.js?h=' + _h16(a).encode() + b'" integrity="' + _hash(a).encode()
        + b'"></script>\r\n<script src="/static/js/b.js?v=9"></script>\r\n')
    assert "mixed.html" in sri.write(tree)
    assert sri.check(tree, strict=True) == []
    assert sri.write(tree) == []


def test_a_present_h_that_is_wrong_is_caught_even_while_lenient(tree):
    """The leniency lets a page stay on ?v=; it never lets a wrong ?h stand, which would be kept for a year."""
    (tree / "one.html").write_bytes(b'<script src="/static/js/a.js?h=0000000000000000"></script>\r\n')
    lenient = sri.check(tree, strict=False)
    assert "static/one.html: /static/js/a.js: the address is stale (run: python scripts/sri.py)" in lenient


def test_while_lenient_a_page_still_on_the_dated_v_is_left_alone(tree):
    """Only the integrity (missing or stale here) is named; the ?v= address is not yet a fault, the icon and picture
    carry no integrity, and the leniency does not read the css inside-out, so no page ?h is called stale."""
    assert sri.check(tree, strict=False) == [
        "static/index.html: /static/css/s.css: integrity is missing (run: python scripts/sri.py)",
        "static/index.html: /static/js/a.js: integrity is missing (run: python scripts/sri.py)",
        "static/index.html: /static/js/b.js: integrity is stale (run: python scripts/sri.py)"]


def test_while_strict_a_page_on_the_dated_v_is_named(tree):
    strict = sri.check(tree, strict=True)
    assert "static/index.html: /static/js/a.js: the address is missing a ?h (run: python scripts/sri.py)" in strict
    assert "static/index.html: /static/assets/logo.png: the address is missing a ?h (run: python scripts/sri.py)" in strict


def test_an_edit_of_a_file_makes_its_address_and_hash_stale_until_the_tool_runs_again(tree):
    sri.write(tree)
    (tree / "js" / "a.js").write_bytes(b"var a = 3;\n")
    assert sri.check(tree, strict=True) == [
        "static/index.html: /static/js/a.js: the address is stale (run: python scripts/sri.py)",
        "static/index.html: /static/js/a.js: integrity is stale (run: python scripts/sri.py)"]
    sri.write(tree)
    assert sri.check(tree, strict=True) == []


def test_a_file_a_page_loads_that_is_not_there_stops_the_tool(tree):
    page = tree / "index.html"
    page.write_bytes(page.read_bytes() + b'<script src="/static/js/gone.js"></script>\n')
    with pytest.raises(FileNotFoundError, match="/static/js/gone.js"):
        sri.check(tree, strict=True)


def test_the_command_checks_and_writes(tree):
    run = [sys.executable, str(TOOL), "--static", str(tree)]
    checked = subprocess.run(run + ["--check"], capture_output=True, text=True)
    assert checked.returncode == 1 and "integrity is missing (run: python scripts/sri.py)" in checked.stdout
    written = subprocess.run(run, capture_output=True, text=True)
    assert written.returncode == 0 and "static/index.html: updated\n" in written.stdout
    assert subprocess.run(run + ["--check"], capture_output=True, text=True).returncode == 0


# --- every way HTML lets an attribute be written. The first regex-based reading of the pages saw only the first. ---

_WRITTEN = [
    '<script src="/static/js/a.js?v=1"{}></script>',
    "<script src='/static/js/a.js?v=1'{}></script>",
    "<script src=/static/js/a.js?v=1{}></script>",
    "<script defer src = '/static/js/a.js?v=1'{} data-x='>'></script>",
    '<SCRIPT TYPE=module SRC="/static/js/a.js"{}></SCRIPT>',
    '<script data-src="/static/js/b.js" title="a > b"\n        src="/static/js/a.js"{}\n        defer></script>',
    '<script src="/static/js/a.js&#63;v=1"{}></script>',
    '<script src="/static/js/a.js"{}/>',
]
_STYLED = [
    "<link rel=stylesheet href=/static/css/s.css?v=1{}>",
    "<link href='/static/css/s.css'{} rel='alternate stylesheet'>",
    "<LINK REL='StyleSheet' HREF='/static/css/s.css'{}/>",
]


@pytest.mark.parametrize("tag, file", [(t, "js/a.js") for t in _WRITTEN] + [(t, "css/s.css") for t in _STYLED])
def test_a_tag_is_seen_and_stamped_however_its_attributes_are_written(tree, tag, file):
    """The parser sees the tag whatever the quoting; one run gives it the right ?h and integrity, and a second run
    leaves it be. The address and the integrity may land in either order in the text."""
    page = tree / "index.html"
    start = "<!doctype html>\n<p>é, then the tag</p>\n  "
    page.write_text(start + tag.format("") + "\n", encoding="utf-8", newline="")
    assert sri.write(tree) == ["index.html"]
    after = page.read_text(encoding="utf-8")
    data = (tree / file).read_bytes()
    assert f"/static/{file}?h={_h16(data)}" in after
    assert f'integrity="{_hash(data)}"' in after
    assert after.startswith(start)
    assert sri.check(tree, strict=True) == [] and sri.write(tree) == []     # idempotent


@pytest.mark.parametrize("stale", ["integrity='sha384-old'", "integrity=sha384-old", 'INTEGRITY = "sha384-old"',
                                   "integrity", 'integrity=""'])
def test_a_stale_integrity_is_replaced_however_it_is_written(tree, stale):
    page = tree / "index.html"
    a = (tree / "js" / "a.js").read_bytes()
    page.write_text(f"<script {stale} src='/static/js/a.js?h={_h16(a)}' defer></script>\n",
                    encoding="utf-8", newline="")
    assert sri.check(tree, strict=True) == [
        "static/index.html: /static/js/a.js: integrity is stale (run: python scripts/sri.py)"]
    sri.write(tree)
    assert page.read_text(encoding="utf-8") == (
        f'<script integrity="{_hash(a)}" src=\'/static/js/a.js?h={_h16(a)}\' defer></script>\n')


def test_a_right_address_and_integrity_are_left_as_they_are_written(tree):
    page = tree / "index.html"
    a = (tree / "js" / "a.js").read_bytes()
    text = f"<script src='/static/js/a.js?h={_h16(a)}' integrity='{_hash(a)}'></script>\n"
    page.write_text(text, encoding="utf-8", newline="")
    assert sri.check(tree, strict=True) == [] and sri.write(tree) == []
    assert page.read_text(encoding="utf-8") == text


def test_the_browser_reads_the_first_integrity_of_a_tag_and_so_does_the_tool(tree):
    page = tree / "index.html"
    a = (tree / "js" / "a.js").read_bytes()
    page.write_text(f'<script src="/static/js/a.js?h={_h16(a)}" integrity="sha384-old" '
                    f'integrity="{_hash(a)}"></script>\n', encoding="utf-8")
    assert sri.check(tree, strict=True) == [
        "static/index.html: /static/js/a.js: integrity is stale (run: python scripts/sri.py)"]


def test_what_is_not_a_tag_of_the_page_is_not_touched(tree):
    page = tree / "index.html"
    text = ('<!-- <script src="/static/js/gone.js"></script> -->\n'
            '<script>var t = \'<script src="/static/js/gone.js">\';</script>\n'
            '<link rel="preload" as="script" href="/static/js/a.js">\n'
            '<script data-src="/static/js/gone.js"></script>\n')
    page.write_text(text, encoding="utf-8", newline="")
    sri.write(tree)
    out = page.read_text(encoding="utf-8")
    assert out.count("gone.js") == text.count("gone.js")                    # comment, string and data-src untouched
    # the preload link carries no integrity (not a stylesheet), but its address does get a ?h
    assert f'href="/static/js/a.js?h={_h16((tree / "js" / "a.js").read_bytes())}"' in out
    assert "integrity" not in out


def test_a_loop_of_files_loading_one_another_is_refused(tree):
    (tree / "css" / "one.css").write_bytes(b"@import url('/static/css/two.css');\n")
    (tree / "css" / "two.css").write_bytes(b"@import url('/static/css/one.css');\n")
    with pytest.raises(ValueError, match="load one another in a loop"):
        sri.check(tree, strict=True)


def test_every_page_and_stylesheet_in_the_static_tree_is_checked(tree):
    (tree / "more").mkdir()
    (tree / "more" / "deep.html").write_text("<script src='/static/js/a.js?h=bad0000000000000'></script>\n",
                                             encoding="utf-8")
    lines = sri.check(tree, strict=True)
    assert "static/more/deep.html: /static/js/a.js: the address is stale (run: python scripts/sri.py)" in lines
    assert "more/deep.html" in sri.write(tree) and sri.check(tree, strict=True) == []
