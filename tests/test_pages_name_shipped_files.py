"""A page names no file of the vault's own that the vault does not ship.

Every ``/static/`` address in the HTML of a page (a script, a stylesheet, an icon, a picture, a link) is a file under
``static/``. A tag naming one that is not there costs every visitor a request that fails, and makes the genuine page
look different from its signed list of files (.github/scripts/web_manifest.py), where the missing file cannot be.
"""
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import pytest

pytestmark = pytest.mark.unit

STATIC = Path(__file__).resolve().parents[1] / "static"
PAGES = sorted(STATIC.rglob("*.html"))
ADDRESSES = ("src", "href", "poster", "data", "action", "srcset", "imagesrcset")


class _Addresses(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.named = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name not in ADDRESSES or not value:
                continue
            found = [part.split()[0] for part in value.split(",") if part.split()] if name.endswith("srcset") else [value]
            self.named += [(tag, name, address) for address in found]


def _missing(html):
    """Each (tag, attribute, address) of ``html`` that names a /static/ file which is not there."""
    reader = _Addresses()
    reader.feed(html)
    reader.close()
    return [(tag, name, address) for tag, name, address in reader.named
            if urlsplit(address).path.startswith("/static/") and not urlsplit(address).netloc
            and not (STATIC / urlsplit(address).path[len("/static/"):]).is_file()]


def test_there_are_pages_to_read():
    assert {"index.html", "note-link.html", "public-link.html", "upload-link.html", "recording.html"} <= {
        page.name for page in PAGES}


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_a_page_names_only_files_the_vault_ships(page):
    assert _missing(page.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_a_page_has_the_icon_tag_the_brand_is_written_to(page):
    """brand.js writes the vault's own icon to the page's tag and makes none: a page without the tag would lose it."""
    assert page.read_text(encoding="utf-8").count('<link rel="icon"') == 1
    assert """document.querySelector('link[rel="icon"]')""" in (STATIC / "js" / "brand.js").read_text(encoding="utf-8")


def test_the_reader_sees_a_missing_file_however_it_is_named():
    html = ("<link rel=icon href=/static/no-such.ico><script src='/static/js/no-such.js?v=1'></script>"
            '<img srcset="/static/no-such.png 1x, /static/index.html 2x"><img src="/static/index.html?v=2">'
            '<a href="/p/token">x</a><img src="https://elsewhere.example/static/no-such.png">')
    assert [address for _tag, _name, address in _missing(html)] == [
        "/static/no-such.ico", "/static/js/no-such.js?v=1", "/static/no-such.png"]
