"""Words in the accent, a link first of all, are read with ease: 4.5 to 1 or better (WCAG 2.2, 1.4.3), in both looks,
light and dark, in every accent and on every background a person can choose, at rest and under the mouse. At rest
orange was 3 to 1 on an inset place and sky 3.4; under the mouse a link used to turn paler still: 3.7 to 1 in the accent
the vault comes with, 2.8 in orange. The same for what acts as a link (a file's name, the way back up the folders, a
button that is only words), for words on a tint of the accent, and for the notice across the top, which was pale words
on a pale ground in the dark. Offline, worked out from the style sheets."""
import itertools
import re

import pytest

from test_coloured_words_can_be_read import (BACKGROUNDS, BOTH, LOOKS, THEMES, _colour, _hex, _names, _over, _rule,
                                             _rules)
from test_people_palette import _contrast
from test_small_text_can_be_read import CSS

pytestmark = pytest.mark.unit

SURFACES = ("--surface-0", "--surface-1", "--surface-2", "--surface-3")
GROUNDS = SURFACES[:3]                     # a card, the page, an inset place: where words stand
# What is drawn in the accent itself, for it is a picture: 3 to 1 is asked of it where it says something, and nothing
# where words beside it say the same. (A rule for the dark alone may use the accent: there it is bright enough.)
PICTURES = {
    ".sidebar-item.active .sidebar-icon", ".stat-tile", ".entity-tile", ".vault-tile", ".zk-lock-control",
    ".vault-zk-locked .vault-tile-locked", ".info-stat-icon", ".file-tile .tile-icon", ".drop-zone-content .icon",
    ".exp-row.open .exp-toggle", ".rooms-empty-art", ".chat-call-icon", ".chat-call-btn", ".chat-empty-art",
    ".chat-tool.is-on", '.chat-tool[aria-expanded="true"][aria-haspopup]', '.chat-act[title="Reply"]:hover',
    ".chat-file-btn:hover", ".chat-banner-icon"}
# What is filled with the accent and has nothing written on it: a bar that fills up, a dot, the mark at a menu's entry.
BARE = {
    ".plan-meter::-webkit-progress-value", ".plan-meter::-moz-progress-bar", ".act-progress::before", ".chat-dots i",
    ".progress-bar-fill", ".kw-bar span", ".up-bar-fill", ".sidebar-item.active::before",
    ".chat-item.is-active::before", ".chat-shell.rail-collapsed .chat-item.is-unread .chat-item-avatar::after",
    ".ct-dot", ".wn-dot", ".wn-p-dot",
    '.settings-advanced-switch[aria-checked="true"] .settings-advanced-thumb', ".wn-p-switch.is-on",
    ".wn-entry.is-here::after"}
# The small pictures of the app in the welcome tour, and the pages of a public link, which have the one accent.
OTHER_SHEETS = {"welcome-tour.css", "public-page.css"}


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
        dark = {'[data-theme="dark"]', '[data-theme="dark"][data-accent]', f'[data-theme="dark"]{own}'}
        asked = {":root", own} | (dark if theme == "dark" else set())
        for heads, body in _rules(CSS["theme.css"]):
            if asked & set(heads):
                said = r"(--(?:brand-words|brand-on-tint|brand-fill|brand-fill-ink|link-hover))\s*:\s*([^;]+)"
                names.update(re.findall(said, body))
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
def test_words_in_the_accent_read_wherever_they_stand_in_every_accent(look, theme):
    low = {}
    for at, names in _every(look, theme):
        for surface in GROUNDS:
            under = _colour(names[surface], names)
            for share in (0, 12, 14, 16):                   # the tints a badge, a chosen entry or initials stand on
                on = _over(_colour(names["--brand-secondary"], names)[:3] + (share / 100,), under)
                for ink in ("--brand-on-tint",) + (("--brand-words",) if not share else ()):
                    low[(*at, surface, share, ink)] = _contrast(_hex(_colour(names[ink], names)), _hex(on))
    assert {at: round(it, 2) for at, it in low.items() if it < 4.5} == {}
    # They still are the accent's: another colour in every accent, and what the vault comes with looks as it did.
    for ink in ("--brand-words", "--brand-on-tint"):
        assert len({_hex(_colour(names[ink], names)) for (_, background), names in _every(look, theme)
                    if not background}) == 6
    names = _names(look, theme, "")
    own, words = (_colour(names[n], names) for n in ("--brand-secondary", "--brand-words"))
    assert max(abs(a - b) for a, b in zip(own, words)) < 4


def test_no_words_are_drawn_in_the_accent_itself():
    """Two names say it, once: --brand-words on a plain ground, --brand-on-tint on a tint of the accent."""
    raw = set()
    for sheet, css in CSS.items():
        for heads, body in _rules(css):
            said = re.search(r"(?:^|[;\s])color\s*:\s*([^;]+)", body)
            if said and re.search(r"--brand-(secondary|strong|accent)", said.group(1)) and sheet not in OTHER_SHEETS:
                raw |= {head for head in heads if not head.startswith('[data-theme="dark"]')}
    assert raw - PICTURES == {".chip"}                      # a department's own colour, counted in its own test
    assert PICTURES <= raw


@BOTH
@THEMES
def test_what_is_written_on_the_accent_reads_in_every_accent(look, theme):
    """The number of unread chats was white on orange, 3.6 to 1; a room's, in the dark, white on bright teal, 1.9."""
    low = {}
    for at, names in _every(look, theme):
        ink = _hex(_colour(names["--brand-fill-ink"], names))
        for fill in ("--brand-fill",) + (("--brand-strong",) if theme == "light" else ()):      # the big buttons
            low[(*at, fill)] = _contrast(ink, _hex(_colour(names[fill], names)))
    assert {at: round(it, 2) for at, it in low.items() if it < 4.5} == {}


def test_every_fill_of_the_accent_says_what_is_written_on_it():
    """Whoever fills something with the accent takes --brand-fill and writes on it in --brand-fill-ink, or names it
    among those that have nothing written on them."""
    bare, wrong = set(), []
    for sheet, css in CSS.items():
        for heads, body in _rules(css):
            for fill in re.findall(r"(?:^|[;\s])background(?:-color|-image)?\s*:\s*([^;]+)", body):
                # A tint is no fill: mixed with something else, or less than half of it.
                solid = re.sub(r"color-mix\((?:[^()]|\([^()]*\))*\)", "", fill)
                if sheet in OTHER_SHEETS or not re.search(r"--brand-(secondary|strong|accent|fill)", solid):
                    continue
                if "--brand-fill" in solid or "--brand-strong" in solid:
                    if "var(--brand-fill-ink" not in body and heads != ['[data-theme="dark"] .btn-primary']:
                        wrong.append((sheet, heads[-1], fill))
                elif "--chip" not in solid:
                    bare |= set(heads)
                    assert not re.search(r"(?:^|[;\s])color\s*:", body), (sheet, heads)
    assert wrong == []
    assert bare == BARE


@BOTH
@THEMES
def test_the_words_of_a_notice_and_the_link_on_it_can_be_read(look, theme):
    banner = _rule("activity.css", ".notice-banner", theme)
    for at, names in _every(look, theme):
        on = _colour(banner["background"], names)
        for ink in (banner["color"], _rule("theme.css", "a:hover", theme)["color"]):
            assert _contrast(_hex(_colour(ink, names)), _hex(on)) >= 4.5, (at, ink)


def test_what_acts_as_a_link_takes_the_same_colour_under_the_mouse():
    """One place says the colour. Those that are pictures are left out."""
    raw = [(sheet, heads[-1], colour) for sheet, heads, colour in _under_the_mouse()
           if "--brand" in colour and colour != "var(--brand-fill-ink)" and not PICTURES & set(heads)]
    assert raw == []
    using = {head for _, heads, colour in _under_the_mouse() if colour == "var(--link-hover)" for head in heads}
    assert {"a:hover", ".file-name:hover", ".tc-restrict-crumbs a:hover", ".up-btn-text:hover"} <= using
    # Set once for light and once for dark, and no look sets it again.
    assert [sheet for sheet, css in CSS.items() for _ in re.findall(r"--link-hover\s*:", css)] == ["theme.css"] * 2
    assert set(LOOKS) <= set(CSS)
