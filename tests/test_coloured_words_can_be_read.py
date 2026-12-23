"""Words in a colour of their own read on the tint they stand on: WCAG AA's 4.5:1, worked out from the stylesheets.

A department's name was written in the department's colour on a tint of that same colour: amber on pale amber was 2:1.
So were the small badges ("In use by default", "Copy"), the heading of the Danger zone and "Published" on a department.
Every background a person can choose is tried, in both looks, light and dark; a department's name in every colour the
palette offers and in the brightest and darkest an administrator can type.
"""
import re
from pathlib import Path

import pytest

from test_people_palette import _contrast
from test_small_text_can_be_read import CSS

pytestmark = pytest.mark.unit

LOOKS = ("redesign.css", "ui-v2.css")
BACKGROUNDS = ("", "graphite", "navy", "ocean", "warm", "ember", "forest", "plum")
PALETTE = ("#14b8a6", "#6366f1", "#8b5cf6", "#f43f5e", "#f97316", "#0ea5e9", "#10b981", "#f59e0b")
TYPED = ("#ffffff", "#000000", "#ffff00", "#00ff00", "#00ffff", "#0000ff", "#ff0000", "#ff00ff", "#808080", "#fde68a")
BOTH = pytest.mark.parametrize("look", LOOKS)
THEMES = pytest.mark.parametrize("theme", ["light", "dark"])


def _rules(css):
    return [([s.strip() for s in head.split(",")], body) for head, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css)]


def _said(body):
    """The declarations of a rule: {name: value}."""
    return {name.strip(): value.strip() for name, _, value in (d.partition(":") for d in body.split(";")) if value}


def _names(look, theme, background):
    """What every custom property is worth in one look, theme and background, with the look's own accent."""
    asked = {":root"} | ({'[data-theme="dark"]'} if theme == "dark" else set())
    if background:
        asked |= {f'[data-bg="{background}"]'}
        asked |= {f'[data-theme="dark"][data-bg="{background}"]'} if theme == "dark" else set()
    out = {}
    for sheet in ("tokens.css", "theme.css", look):
        for heads, body in _rules(CSS[sheet]):
            if asked & set(heads):
                out.update({k: v for k, v in _said(body).items() if k.startswith("--")})
    return out


def _parts(text):
    """The arguments of a function: split at the commas outside any brackets."""
    out, depth = [""], 0
    for c in text:
        depth += (c == "(") - (c == ")")
        if c == "," and not depth:
            out.append("")
        else:
            out[-1] += c
    return [part.strip() for part in out]


def _colour(value, names):
    """A colour as (red, green, blue, how opaque)."""
    value = value.strip()
    if value in ("transparent", "none"):
        return 0, 0, 0, 0
    if value.startswith("#"):
        digits = value[1:] if len(value) == 7 else "".join(c * 2 for c in value[1:])
        return tuple(int(digits[i:i + 2], 16) for i in (0, 2, 4)) + (1,)
    call = re.fullmatch(r"([\w-]+)\((.*)\)", value, re.S)
    assert call, value
    kind, inside = call.groups()
    if kind in ("rgb", "rgba"):
        numbers = [float(n) for n in re.findall(r"[\d.]+", inside)]
        return tuple(numbers[:3]) + (numbers[3] if len(numbers) > 3 else 1,)
    if kind == "var":
        name, *second = _parts(inside)
        return _colour(names[name] if name in names else ",".join(second), names)
    assert kind == "color-mix", value
    _, first, second = _parts(inside)
    share = float(re.search(r"([\d.]+)%$", first).group(1)) / 100
    a, b = _colour(first.rsplit(" ", 1)[0], names), _colour(second, names)
    whole = a[3] * share + b[3] * (1 - share)
    return tuple((a[i] * a[3] * share + b[i] * b[3] * (1 - share)) / whole for i in range(3)) + (whole,)


def _over(top, under):
    return tuple(top[i] * top[3] + under[i] * (1 - top[3]) for i in range(3)) + (1,)


def _hex(colour):
    return "#" + "".join(f"{round(c):02x}" for c in colour[:3])


def _rule(sheet, selector, theme):
    """What a selector says in one theme: its own rules, then those the dark theme adds."""
    out = {}
    for asked in [selector] + ([f'[data-theme="dark"] {selector}'] if theme == "dark" else []):
        for heads, body in _rules(CSS[sheet]):
            if asked in heads:
                out.update(_said(body))
    assert out, (sheet, selector)
    return out


def _low(look, theme, sheet, words, ground=None, surfaces=("0", "1"), more=None, hovered=False):
    """The least contrast of the words of one rule on the ground of another (or the same), over every background."""
    ink = _rule(sheet, words, theme)["color"]
    tint = _rule(sheet, ground or words, theme).get("background", "transparent")
    low = []
    for background in BACKGROUNDS:
        names = {**_names(look, theme, background), **(more or {})}
        for surface in surfaces:
            under = [_colour(names[f"--surface-{surface}"], names)]
            if hovered:
                under.append(_over(_colour(names["--hover-overlay"], names), under[0]))
            for base in under:
                on = _over(_colour(tint, names), base)
                low.append((round(_contrast(_hex(_over(_colour(ink, names), on)), _hex(on)), 2), background, surface))
    return min(low)


@BOTH
@THEMES
@pytest.mark.parametrize("colours", [PALETTE, TYPED], ids=["palette", "typed"])
def test_the_name_of_a_department_reads_in_every_colour(look, theme, colours):
    low = {c: _low(look, theme, look, ".chip", surfaces=("0", "1", "2"), more={"--chip": c}, hovered=True)
           for c in colours}
    assert {c: at for c, at in low.items() if at[0] < 4.5} == {}
    # And still tells the departments apart: the name keeps some of the colour.
    names = _names(look, theme, "")
    ink = _rule(look, ".chip", theme)["color"]
    shades = {_hex(_colour(ink, {**names, "--chip": c})) for c in PALETTE}
    assert len(shades) == len(PALETTE)


@BOTH
@THEMES
@pytest.mark.parametrize("words", [".ear-badge-system", ".epc-badge-system", ".epc-badge-default", ".epc-badge-notsent",
                                   ".ci-badge-copy", ".ci-badge-move", ".vault-badge-zk", ".vga-members",
                                   ".notif-mark-all"])
def test_the_small_words_in_a_colour_read(look, theme, words):
    assert _low(look, theme, "components.css", words)[0] >= 4.5


def test_the_danger_zone_is_drawn_by_those_rules():
    """Its heading was coloured where it stands: white on the bright red."""
    page = (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(encoding="utf-8")
    card = page[:page.index("Danger Zone</h3>")].rsplit('<div class="card ', 1)[1]
    assert card.startswith('card-danger">') and "style=" not in card, card


@BOTH
@THEMES
def test_the_heading_of_the_danger_zone_and_a_departments_note_read(look, theme):
    head = ".card-danger > .card-header"
    assert _low(look, theme, "components.css", f"{head} h3", head)[0] >= 4.5
    assert _low(look, theme, look, ".entity-note")[0] >= 4.5


@BOTH
@THEMES
def test_the_words_of_what_is_chosen_read(look, theme):
    """The page open in the menu, the department open in the tree, the look chosen, the hit the arrow keys are on, the
    first words of the chat that is open."""
    for words in (".sidebar-item.active", ".tree-node.active", ".ui-choice.selected"):
        assert _low(look, theme, look, words)[0] >= 4.5, words
    assert _low(look, theme, "search.css", ".topsearch-item.is-active .topsearch-item-title",
                ".topsearch-item.is-active", surfaces=("0",))[0] >= 4.5
    chosen = _rule("chat.css", ".chat-shell", theme)["--chat-selected"]
    assert _low(look, theme, "chat.css", ".chat-item.is-active .chat-item-preview", ".chat-item.is-active",
                more={"--chat-selected": chosen})[0] >= 4.5


@BOTH
@THEMES
def test_a_row_under_the_pointer_is_shaded_once(look, theme):
    """A table's row was shaded on the row and again on its cells, and its captions fell under 4.5:1."""
    assert not [heads for heads, body in _rules(CSS[look]) for head in heads
                if re.search(r"-row:hover\s*>\s*td$", head) and "background" in _said(body)]
    shaded = [sheet for sheet in ("components.css", "tables.css", look) for heads, body in _rules(CSS[sheet])
              for head in heads if re.search(r"tr:hover(\s+td)?$", head) and "background" in _said(body)]
    assert shaded, "no rule shades a table's row"
    for background in BACKGROUNDS:
        names = _names(look, theme, background)
        under = _over(_colour(names["--hover-overlay"], names), _colour(names["--surface-0"], names))
        assert _contrast(_hex(_colour(names["--text-tertiary"], names)), _hex(under)) >= 4.5, background
