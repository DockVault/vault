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


def test_the_signs_in_date_and_time_fields_are_light_in_the_dark():
    [its] = [selector for selector, body in _rules("theme.css") if "color-scheme: dark" in body]
    assert its.startswith('[data-theme="dark"] input:is(')
    assert re.findall(r'type="([\w-]+)"', its) == ["date", "time", "datetime-local", "month", "week"]
