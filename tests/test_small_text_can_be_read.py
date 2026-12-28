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


def _ink(css, selector, theme):
    """The text colour ``selector`` has in one theme: the dark theme's own rule, or the one for both."""
    for asked in ([r'\[data-theme="dark"\] '] if theme == "dark" else []) + [""]:
        found = re.search(r"^" + asked + re.escape(selector) + r"\s*\{([^}]*)\}", css, re.M)
        colour = found and re.search(r"(?:^|[;\s])color:\s*(#[0-9a-fA-F]{3,6})\b", found.group(1))
        if colour:
            return "#" + "".join(c * 2 for c in colour.group(1)[1:]) if len(colour.group(1)) == 4 else colour.group(1)
    raise AssertionError(selector)


def test_the_chosen_part_of_a_switch_reads_on_every_accent_of_the_dark_look():
    """"All" or "Table", filled with the accent: white on the dark theme's bright teal was 1.86:1."""
    css = CSS["redesign.css"]
    chosen = re.search(r"^\.seg-btn\.active\s*\{([^}]*)\}", css, re.M).group(1)
    assert "background: var(--brand-fill);" in chosen and "color: var(--brand-fill-ink);" in chosen
    assert not re.search(r'data-theme="dark"\][^{]*\.seg-btn\.active', css)
    inks = re.findall(r"--brand-fill-ink:\s*(#[0-9a-f]{6})", CSS["theme.css"])       # light, then dark
    accents = {name: _colours(body)["brand-secondary"] for name, body in
               re.findall(r'^\[data-theme="dark"\]\[data-accent="(\w+)"\]\s*\{([^}]*)\}', css, re.M)}
    assert len(accents) == 6
    ink = inks[1]
    assert {name: round(_contrast(ink, colour), 2) for name, colour in accents.items()
            if _contrast(ink, colour) < 4.5} == {}
    light = _backgrounds(css, "light")["slate"]["brand-secondary"]
    assert len(inks) == 2 and _contrast(inks[0], light) >= 4.5


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("sheet", ["redesign.css", "ui-v2.css"])
def test_the_count_on_the_bell_reads(sheet, theme):
    red = _backgrounds(CSS[sheet], theme)["slate"]["error"]
    assert _contrast(_ink(CSS["components.css"], ".notif-badge", theme), red) >= 4.5


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("sheet", ["redesign.css", "ui-v2.css"])
def test_the_words_on_a_red_a_green_and_an_amber_button_read(sheet, theme):
    """"Delete" was white on the dark theme's bright red (2.77:1), "Invalidate" on its amber (1.67:1)."""
    css = re.sub(r",\s*\n", ", ", CSS[sheet])                              # one rule for several buttons, on one line
    fills = _backgrounds(CSS[sheet], theme)["slate"]
    filled = {name: colour for name, colour in (("danger", "error"), ("success", "success"), ("warning", "warning"))
              if re.search(rf"^\.btn-{name}\s*\{{ background: var\(--{colour}\);", css, re.M)}
    assert {"danger", "success"} <= set(filled)                          # Console v2's amber one is only tinted
    for name, colour in filled.items():
        ink = "#ffffff"
        for dark, asked, body in re.findall(r'^(\[data-theme="dark"\] )?(\.btn-[^{]*)\{([^}]*)\}', css, re.M):
            said = re.search(r"(?:^|[;\s])color:\s*(#[0-9a-f]{3,6})\b", body)
            if said and f".btn-{name}" in re.split(r"[\s,]+", asked) and (theme == "dark" or not dark):
                ink = "#ffffff" if said.group(1) == "#fff" else said.group(1)
        assert _contrast(ink, fills[colour]) >= 4.5, name


def test_the_public_pages_wear_the_same_greys_as_the_app():
    for theme in ("light", "dark"):
        ours, theirs = _backgrounds(CSS["ui-v2.css"], theme)["slate"], _backgrounds(CSS["tokens.css"], theme)["slate"]
        assert {k: v for k, v in ours.items() if k.startswith("text-")} \
            == {k: v for k, v in theirs.items() if k.startswith("text-")}


def test_every_colour_a_rule_asks_for_has_a_value():
    """var(--name) with no fallback makes the whole declaration worthless when nothing sets the name: a line that was
    to be a hairline was drawn in the text's own colour, or not at all. With a fallback it is the fallback that is
    drawn, in both themes: the band of a group call was white in the dark. In a style sheet, a page or a script."""
    said = {p.name: p.read_text(encoding="utf-8") for folder, kind in (("js", "*.js"), (".", "*.html"))
            for p in (ROOT / "static" / folder).glob(kind)}
    given = {name for text in [*CSS.values(), *said.values()] for name in re.findall(r"(--[\w-]+)\s*:", text)}
    given |= {name for text in said.values() for name in re.findall(r"setProperty\(\s*['\"](--[\w-]+)", text)}
    given |= {"--error-color"}                                     # the brand's own (app.js, setting-brand-error-color)
    asked = {(name, where) for where, text in [*CSS.items(), *said.items()]
             for name in re.findall(r"var\(\s*(--[\w-]+)", text)}
    assert ("--surface-0", "group_calls.css") in asked and ("--error-strong", "index.html") in asked
    assert {(name, where) for name, where in asked if name not in given} == set()
    # The border's two names are the look's own border colour, in every theme and on every background.
    root = re.search(r"^:root \{(.*?)^\}", CSS["theme.css"], re.S | re.M).group(1)
    assert "--border-color: var(--surface-3);" in root and "--border: var(--surface-3);" in root
    pages = [p.name for p in (ROOT / "static").glob("*.html") if "/css/components.css" in p.read_text(encoding="utf-8")]
    assert "index.html" in pages
    for page in pages:
        assert "/css/theme.css" in (ROOT / "static" / page).read_text(encoding="utf-8"), page
