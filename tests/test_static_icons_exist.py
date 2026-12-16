"""Every page the vault serves names an icon that exists: a public link's page, a recording's and an upload
link's named /static/favicon.ico, which the image has never had, so each of them asked for a file that was not
there before the branding script set the icon (and kept asking when it could not). They now name the built-in
icon the main page and the default branding use."""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "static"
ICON = re.compile(r'<link\b[^>]*\brel="(?:shortcut )?icon"[^>]*>', re.I)
HREF = re.compile(r'\bhref="([^"]+)"')


def _icons():
    for page in sorted(STATIC.glob("*.html")):
        for tag in ICON.findall(page.read_text(encoding="utf-8")):
            yield page.name, HREF.search(tag).group(1)


def test_every_page_names_an_icon_that_is_in_the_image():
    found = list(_icons())
    named = {page for page, _ in found}
    assert {"index.html", "note-link.html", "public-link.html", "recording.html", "upload-link.html"} <= named, found
    for page, href in found:
        assert href.startswith("/static/"), (page, href)
        path = STATIC / href[len("/static/"):].split("?", 1)[0]
        assert path.is_file(), f"{page} names {href}, which the image does not have"


def test_the_public_pages_name_the_icon_the_main_page_and_the_default_branding_use():
    from app.config.branding import BrandingConfig
    default = BrandingConfig.model_fields["favicon_url"].default
    icons = dict(_icons())
    assert icons["index.html"].split("?", 1)[0] == default
    for page in ("note-link.html", "public-link.html", "recording.html", "upload-link.html"):
        assert icons[page] == icons["index.html"], (page, icons[page])
