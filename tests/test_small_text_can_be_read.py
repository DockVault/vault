"""The grey of small text reads on every surface it stands on, and no rule asks for a colour that has no value.

Labels, captions, times and addresses are written in --text-tertiary and --text-secondary, most of them at 11 to
13 px. WCAG AA asks 4.5:1 of text that small. The ratios are computed from the stylesheets' own values: the two looks
and the public pages, light and dark, and every background a person can choose.
"""
import re
from pathlib import Path

import pytest

from test_people_palette import _contrast

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
CSS = {p.name: re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S)
       for p in sorted((ROOT / "static" / "css").glob("*.css"))}
LOOKS = {"redesign.css": 7, "ui-v2.css": 7, "tokens.css": 0}         # and how many other backgrounds each offers
SURFACES = ("surface-0", "surface-1", "surface-2")                   # a card, the page, a hovered or inset place
# Asked for in components.css and still without a value: take one off once it has one. Not one more.
WITHOUT_A_VALUE = {"--primary", "--primary-light", "--text-1", "--text-2", "--text-3"}


def _colours(text):
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b", text))


def _backgrounds(css, theme):
    """Each background of a look in one theme: {name: its colours}."""
    base = _colours(re.search(r"^:root \{(.*?)^\}", css, re.S | re.M).group(1))
    dark = r'\[data-theme="dark"\]' if theme == "dark" else ""
    if dark:
        base.update(_colours(re.search(r"^" + dark + r" \{(.*?)^\}", css, re.S | re.M).group(1)))
    out = {"slate": base}
    for name, body in re.findall(r"^" + dark + r'\[data-bg="(\w+)"\]\s*\{([^}]*)\}', css, re.M):
        if "surface-0" in _colours(body):
            out[name] = {**base, **_colours(body)}
    return out


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("sheet", list(LOOKS))
def test_grey_text_reads_on_every_surface(sheet, theme):
    looks = _backgrounds(CSS[sheet], theme)
    assert len(looks) == 1 + LOOKS[sheet], list(looks)
    poor = {}
    for name, colours in looks.items():
        for text in ("text-secondary", "text-tertiary"):
            for surface in SURFACES:
                ratio = _contrast(colours[text], colours[surface])
                if ratio < 4.5:
                    poor[name, text, surface] = round(ratio, 2)
    assert poor == {}


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("sheet", list(LOOKS))
def test_a_caption_still_looks_quieter_than_the_text_beside_it(sheet, theme):
    for colours in _backgrounds(CSS[sheet], theme).values():
        by = [_contrast(colours[text], colours["surface-0"]) for text in ("text-primary", "text-secondary",
                                                                          "text-tertiary")]
        assert by[0] > by[1] + 1 > by[2] + 2, by


def test_the_public_pages_wear_the_same_greys_as_the_app():
    for theme in ("light", "dark"):
        ours, theirs = _backgrounds(CSS["ui-v2.css"], theme)["slate"], _backgrounds(CSS["tokens.css"], theme)["slate"]
        assert {k: v for k, v in ours.items() if k.startswith("text-")} \
            == {k: v for k, v in theirs.items() if k.startswith("text-")}


def test_every_colour_a_rule_asks_for_without_a_second_choice_has_a_value():
    """var(--name) with no fallback makes the whole declaration worthless when nothing sets the name: a line that was
    to be a hairline was drawn in the text's own colour, or not at all."""
    scripts = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "static" / "js").glob("*.js"))
    given = {name for css in CSS.values() for name in re.findall(r"(--[\w-]+)\s*:", css)}
    given |= set(re.findall(r"setProperty\(\s*['\"](--[\w-]+)", scripts))
    asked = {name: sheet for sheet, css in CSS.items() for name in re.findall(r"var\(\s*(--[\w-]+)\s*\)", css)}
    assert {name for name in asked if name not in given} == WITHOUT_A_VALUE
    # The border's two names are the look's own border colour, in every theme and on every background.
    root = re.search(r"^:root \{(.*?)^\}", CSS["theme.css"], re.S | re.M).group(1)
    assert "--border-color: var(--surface-3);" in root and "--border: var(--surface-3);" in root
    pages = [p.name for p in (ROOT / "static").glob("*.html") if "/css/components.css" in p.read_text(encoding="utf-8")]
    assert "index.html" in pages
    for page in pages:
        assert "/css/theme.css" in (ROOT / "static" / page).read_text(encoding="utf-8"), page
