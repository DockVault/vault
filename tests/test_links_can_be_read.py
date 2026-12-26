"""A link under the mouse is read as easily as one that is not: 4.5 to 1 or better (WCAG 2.2, 1.4.3), in both looks,
light and dark, in every accent and on every background a person can choose. It used to turn paler: 3.7 to 1 in the
accent the vault comes with, 2.8 in orange. The same for what acts as a link (a file's name, the way back up the
folders, a button that is only words), and for the notice across the top, which was pale words on a pale ground in the
dark. Offline, worked out from the style sheets."""
import itertools
import re

import pytest

from test_coloured_words_can_be_read import (BACKGROUNDS, BOTH, LOOKS, THEMES, _colour, _hex, _names, _over, _rule,
                                             _rules)
from test_people_palette import _contrast
from test_small_text_can_be_read import CSS

pytestmark = pytest.mark.unit

SURFACES = ("--surface-0", "--surface-1", "--surface-2", "--surface-3")


def _accents(look):
    return sorted(set(re.findall(r'\[data-accent="([\w-]+)"\]', CSS[look])))


def _every(look, theme):
    """What the custom properties are worth, for every accent on every background."""
    accents = _accents(look)
    assert len(accents) == 6
    for accent, background in itertools.product([None, *accents], BACKGROUNDS):
        names = _names(look, theme, background)
        own = f'[data-accent="{accent}"]'
        for asked in [own] + ([f'[data-theme="dark"]{own}'] if theme == "dark" else []):
            for heads, body in _rules(CSS[look]):
                if asked in heads:
                    names.update(re.findall(r"(--[\w-]+)\s*:\s*([^;]+)", body))
        yield (accent, background), names


def _under_the_mouse():
    """(sheet, selector, colour) of every rule that gives words a colour of the brand's while the mouse is on them."""
    for sheet, css in CSS.items():
        for heads, body in _rules(css):
            said = re.search(r"(?:^|[;\s])color\s*:\s*([^;]+)", body)
            if said and any(":hover" in head for head in heads):
                yield sheet, heads, said.group(1).strip()


@BOTH
@THEMES
def test_a_link_under_the_mouse_reads_on_every_surface_in_every_accent(look, theme):
    ink = _rule("theme.css", "a:hover", theme)["color"]
    low = {}
    for at, names in _every(look, theme):
        for surface in SURFACES:
            on = _colour(names[surface], names)
            low[(*at, surface)] = _contrast(_hex(_over(_colour(ink, names), on)), _hex(on))
    assert {at: round(it, 2) for at, it in low.items() if it < 4.5} == {}
    # It still is the accent's own: every accent has another colour under the mouse.
    assert len({_hex(_colour(ink, names)) for (_, background), names in _every(look, theme) if not background}) == 6


@BOTH
@THEMES
def test_the_words_of_a_notice_and_the_link_on_it_can_be_read(look, theme):
    banner = _rule("activity.css", ".notice-banner", theme)
    for at, names in _every(look, theme):
        on = _colour(banner["background"], names)
        for ink in (banner["color"], _rule("theme.css", "a:hover", theme)["color"]):
            assert _contrast(_hex(_colour(ink, names)), _hex(on)) >= 4.5, (at, ink)


def test_what_acts_as_a_link_takes_the_same_colour_under_the_mouse():
    """One place says the colour. A picture can be paler (3 to 1): the two that are pictures are left out."""
    pictures = {'.chat-act[title="Reply"]:hover', ".chat-file-btn:hover"}
    raw = [(sheet, heads[-1], colour) for sheet, heads, colour in _under_the_mouse()
           if "--brand" in colour and not pictures & set(heads)]
    assert raw == []
    using = {head for _, heads, colour in _under_the_mouse() if colour == "var(--link-hover)" for head in heads}
    assert {"a:hover", ".file-name:hover", ".tc-restrict-crumbs a:hover", ".up-btn-text:hover"} <= using
    # Set once for light and once for dark, and no look sets it again.
    assert [sheet for sheet, css in CSS.items() for _ in re.findall(r"--link-hover\s*:", css)] == ["theme.css"] * 2
    assert set(LOOKS) <= set(CSS)
