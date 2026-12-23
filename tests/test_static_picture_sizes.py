"""No picture of the web app is far larger than what it is shown at: whoever opens the sign-in page on a slow line
waits for every byte of it. It must still be sharp on a screen of triple density.

Pure files: nothing is started. The reading of a PNG is the standard library's.
"""
import base64
import re
import struct
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "static"
KINDS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".bmp", ".ico"}
DENSITY = 3

# The largest size each picture is drawn at, in pixels of the screen, and where. A new picture needs a line here.
DRAWN_AT = {
    "assets/logo-small.png": 192,       # the icon of a notice and on a phone's Home Screen; in the page 48 at most
    "assets/logo.png": 192,             # the icon on an iPhone's Home Screen
}
ELSEWHERE = {"assets/dockvault-hero.webp": 60_000}      # README.md only, across the page: bytes at most


def _pictures():
    return sorted(p.relative_to(STATIC).as_posix() for p in STATIC.rglob("*") if p.suffix.lower() in KINDS)


def _size(data, name):
    assert data[:8] == b"\x89PNG\r\n\x1a\n", f"{name} is not a PNG"
    return (*struct.unpack(">II", data[16:24]), len(data))


def _png(name):
    return _size((STATIC / name).read_bytes(), name)


def test_every_picture_says_how_large_it_is_drawn():
    assert set(_pictures()) == set(DRAWN_AT) | set(ELSEWHERE)


@pytest.mark.parametrize("name", sorted(DRAWN_AT))
def test_a_picture_is_not_far_larger_than_it_is_drawn(name):
    width, height, weight = _png(name)
    assert DRAWN_AT[name] <= height <= DRAWN_AT[name] * 1.5, f"{name} is {width} x {height}"
    assert weight <= width * height, f"{name} has {weight} bytes for {width * height} pixels: it is not compressed"
    assert weight <= 50_000


@pytest.mark.parametrize("name", sorted(ELSEWHERE))
def test_a_picture_for_another_place_stays_light(name):
    assert (STATIC / name).stat().st_size <= ELSEWHERE[name]


def _heights_in_the_pages():
    """(where, height) of the built-in logo, as the pages and their style sheets draw it."""
    found = []
    for page in sorted(STATIC.glob("*.html")):
        for tag in re.findall(r"<img\b[^>]*\bdata-brand-logo\b[^>]*>", page.read_text(encoding="utf-8")):
            found += [(page.name, int(h)) for h in re.findall(r"height:\s*(\d+)px", tag)]
    for sheet in sorted((STATIC / "css").glob("*.css")):
        for rule, body in re.findall(r"([^{}]+)\{([^{}]*)\}", sheet.read_text(encoding="utf-8")):
            if re.search(r"\bimg\b.*brand-logo|\[data-brand-logo\]|\.pp-brand img", rule):
                found += [(sheet.name, int(h)) for h in re.findall(r"(?<![-\w])height:\s*(\d+)px", body)]
    return found


def test_the_logo_is_sharp_on_a_screen_of_triple_density_wherever_a_page_draws_it():
    drawn = _heights_in_the_pages()
    assert {"index.html", "public-page.css", "ui-v2.css"} <= {where for where, _ in drawn}, drawn
    height = _png("assets/logo-small.png")[1]
    assert [(where, h) for where, h in drawn if h * DENSITY > height] == []


@pytest.mark.parametrize("screen", ["boot-screen", "login-screen"])
def test_the_first_screens_carry_their_logo_in_the_page(screen):
    """WebKit draws nothing before a page has 1,024 pixels of pictures or 200 characters of text, or was read to its
    end: with the logo in a file of its own, the first screen stayed empty until the last script had come."""
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    tag = re.search(r"<img\b[^>]*\bdata-brand-logo\b[^>]*>", page[page.index(f'<div id="{screen}"'):])[0]
    data = re.search(r'src="data:image/png;base64,([A-Za-z0-9+/=]+)"', tag)
    assert data, tag[:120]
    width, height, weight = _size(base64.b64decode(data[1], validate=True), screen)
    assert width * height > 1024 and weight <= 12_000
    assert height >= DENSITY * int(re.search(r"height:\s*(\d+)px", tag)[1])
