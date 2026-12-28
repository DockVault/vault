"""What has the focus is drawn in one solid colour, 3 to 1 or better against whatever it stands on (WCAG 2.2, 1.4.11):
in both looks, light and dark, in every accent and on every background a person can choose. Offline, from the style
sheets alone."""
import itertools
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

CSS = Path(__file__).resolve().parents[1] / "static" / "css"
COMMENT = re.compile(r"/\*.*?\*/", re.S)
RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")
SURFACES = ("--surface-0", "--surface-1", "--surface-2", "--surface-3")


def _rules(name):
    return [(" ".join(selector.split()), body)
            for selector, body in RULE.findall(COMMENT.sub("", (CSS / name).read_text(encoding="utf-8")))]


def _values(name, selector):
    """The custom properties ``selector`` sets, later rules over earlier ones."""
    found = {}
    for its, body in _rules(name):
        if its == selector:
            found.update((key, value.strip()) for key, value in re.findall(r"(--[\w-]+)\s*:\s*([^;]+)", body))
    return found


def _light(colour):
    parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    red, green, blue = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in parts)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(one, other):
    low, high = sorted((_light(one), _light(other)))
    return (high + 0.05) / (low + 0.05)


def _chosen(name, what):
    return sorted({value for selector, _ in _rules(name) for value in re.findall(rf'\[data-{what}="([\w-]+)"\]', selector)})


@pytest.mark.parametrize("dark", [False, True], ids=["light", "dark"])
@pytest.mark.parametrize("name", ["redesign.css", "ui-v2.css"])
def test_the_ring_stands_out_in_every_accent_on_every_background(name, dark):
    accents, grounds = _chosen(name, "accent"), _chosen(name, "bg")
    assert len(accents) == 6 and len(grounds) >= 6
    theme = '[data-theme="dark"]' if dark else ""
    for accent, ground in itertools.product([None, *accents], [None, *grounds]):
        values = _values(name, ":root")
        for more in ([theme] if dark else []) + [f'{theme}[data-{what}="{value}"]' for what, value in
                                                (("accent", accent), ("bg", ground)) if value]:
            values.update(_values(name, more))
        colour = values["--focus-color"]
        while colour.startswith("var("):
            colour = values[colour[4:-1]]
        for surface in SURFACES:
            assert _contrast(colour, values[surface]) >= 3, (accent, ground, surface)


def test_the_ring_is_written_in_one_place_of_each_look():
    for name in ("redesign.css", "ui-v2.css", "tokens.css"):
        said = [(selector, value.strip()) for selector, body in _rules(name)
                for value in re.findall(r"--focus-(?:ring|edge|inset)\s*:\s*([^;]+)", body)]
        assert len(said) == 3 and all(selector == ":root" and "var(--focus-color)" in value for selector, value in said)


def test_the_buttons_of_a_group_show_it_inside_themselves():
    """The group cuts off what stands out of it, and a chosen button can have the ring's own colour."""
    for name in ("redesign.css", "ui-v2.css"):
        assert [body.strip() for selector, body in _rules(name) if ".seg-btn:focus-visible" in selector] == [
            "outline: none; box-shadow: var(--focus-inset);"]
        assert _values(name, ":root")["--focus-inset"].endswith("inset 0 0 0 3px var(--surface-0)")


def test_nothing_that_has_the_focus_is_drawn_faintly():
    faint = re.compile(r"(?:box-shadow|outline|border-color)\s*:[^;]*(?:rgba\(|color-mix\(|--brand-glow|--brand-accent)")
    assert [(sheet.name, selector) for sheet in sorted(CSS.glob("*.css")) for selector, body in _rules(sheet.name)
            if ":focus" in selector and faint.search(body)] == []


def test_what_the_browser_draws_itself_is_drawn_for_the_dark():
    """The signs in date and time fields, tick boxes, lists, scrollbars: said once, for the whole page, and no rule of
    the app takes a part of it back."""
    said = {(sheet.name, selector): " ".join(body.split()) for sheet in sorted(CSS.glob("*.css"))
            for selector, body in _rules(sheet.name) if "color-scheme" in body and sheet.name != "public-page.css"}
    assert said == {("theme.css", '[data-theme="dark"]'): "color-scheme: dark;"}
    [accent] = [selector for selector, body in _rules("theme.css") if "accent-color: var(--brand-secondary)" in body]
    assert accent.startswith(":where(") and '"checkbox"' in accent and '"radio"' in accent


def test_every_button_of_the_app_is_of_a_kind():
    """A .btn alone has no ground, no colour and no line of its own: it looked like nothing else, white in the dark."""
    kinds = re.compile(r"\bbtn-(?:primary|secondary|outline|ghost|danger|success|warning|link|icon)\b")
    static = CSS.parent
    lone = {(p.name, found) for p in [*static.glob("*.html"), *(static / "js").glob("*.js")]
            for found in re.findall(r"""["'`]((?:[\w-]+ )*btn(?: [\w -]*)?)["'`]""", p.read_text(encoding="utf-8"))
            if not kinds.search(found) and not found.endswith(" ")}                # one that ends there is put together
    assert lone == {("note-link.js", "btn")}                                       # a comment names its variable


def test_what_has_no_ring_of_its_own_gets_the_same_one_and_no_rule_loses_to_it():
    """The browser draws its own otherwise, black or white. :where() has no weight: every other rule wins."""
    said = {selector: " ".join(body.split()) for selector, body in _rules("components.css")
            if re.fullmatch(r":where\([^()]*:focus-visible\)", selector)}
    assert said == {":where(:focus-visible)": "outline: 2px solid var(--focus-color); outline-offset: -2px;",
                    ":where(a:focus-visible)": "outline-offset: 2px;"}


def test_tick_boxes_and_lists_have_an_outline_which_safari_draws_too():
    for name in ("redesign.css", "ui-v2.css"):
        said = {selector: " ".join(body.split()) for selector, body in _rules(name)}
        assert said['input:is([type="checkbox"], [type="radio"], [type="range"], [type="file"], [type="color"]):focus'] == (
            "outline: 2px solid var(--focus-color); outline-offset: 1px; box-shadow: none;")
        assert said["select:is(:focus, .form-select:focus, .form-control:focus)"] == (
            "outline: 1px solid var(--focus-color); outline-offset: 0; box-shadow: none;")


def test_the_chats_open_files_do_not_wear_the_look_of_a_button():
    """The newer look dresses .vault-open, the button on a vault's card, with a line and a tint: a conversation with
    its files open had both around all of it, as if it had the focus."""
    script = (CSS.parent / "js" / "chat.js").read_text(encoding="utf-8")
    assert script.count("'files-open'") == 3 and "'vault-open'" not in script
    dressed = [sheet.name for sheet in sorted(CSS.glob("*.css")) for selector, _ in _rules(sheet.name)
               if ".files-open" in selector]
    assert set(dressed) == {"chat.css"}


def test_the_round_buttons_of_a_call_are_seen_on_its_dark_ground_in_the_light_look_too():
    """A call is dark whatever the look is, and the page's ring is a dark colour in the light one. Mutation: the
    buttons wear the page's ring: caught."""
    [ring] = [body for selector, body in _rules("calls.css") if selector == ".call-btn:focus-visible"]
    [colour] = re.findall(r"outline:\s*3px solid (#[0-9a-f]{6})", ring)
    grounds = {value for its in (".call-root", ".call-incoming") for key, value in _values("calls.css", its).items()
               if key in ("--call-bg", "--call-panel", "--call-panel-2")} | {"#121a23"}       # the card that rings
    assert len(grounds) == 4 and all(_contrast(colour, ground) >= 3 for ground in grounds), grounds
