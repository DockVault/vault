"""No style rule makes the browser search the whole page at every press.

``body:has(.menu.active) .x`` reads as "while the menu is open". The browser answers it by looking through the whole
page, the pages opened before and now hidden among them, each time something anywhere in it gets or loses what the rule
asks for; a press on the menu does that several times over. One such rule took 4 to 10 ms of a press at a
server's speed, four times that on a slow phone. A rule that starts at the part of the page it is about
(``.navbar:has(...) ~ div .x``) asks the same of that part alone.

Pure files: nothing is started.
"""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
CSS = sorted((ROOT / "static" / "css").glob("*.css"))

# The rules that do search the whole page, and why each may. Not one more: start a new one lower.
KNOWN = {
    ("calls.css", "body:has(.chat-float:not([hidden])) .call-mini"): "asked only while a call is made small",
    ("chat.css", "body:has(.upload-tray.open) .chat-float"): "asked only while a chat is docked",
    ("chat.css", 'body:has(#upload-tray[style*="block"]) .chat-float'): "asked only while a chat is docked",
}


# What stands before :has( when it is asked of the whole page: html, body, or nothing that names a smaller part.
_THE_PAGE = re.compile(r"(html|body|:root)\b|\*|:(is|where|not)\(|$")


def _split(text, at):
    """The parts of a selector between the characters ``at``, those inside brackets or quotes left alone."""
    parts, depth, quote = [""], 0, ""
    for c in text:
        if quote:
            quote = "" if c == quote else quote
        elif c in "\"'":
            quote = c
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif not depth and c in at:
            parts.append("")
            continue
        parts[-1] += c
    return [part.strip() for part in parts if part.strip()]


def _selectors(css):
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    for before in re.findall(r"([^{};]+)\{", css):
        if not before.strip().startswith("@"):
            yield from (" ".join(selector.split()) for selector in _split(before, ","))


def _searches_the_whole_page(selector):
    """Whether a part of it asks html, body or anything at all what is somewhere inside it (``:has(> .x)`` looks at
    the children only)."""
    for part in _split(selector, " >+~"):
        before, has, inside = part.partition(":has(")
        if has and not inside.lstrip().startswith((">", "+", "~")) and _THE_PAGE.match(before):
            return True
    return False


def _found(css):
    return [selector for selector in _selectors(css) if _searches_the_whole_page(selector)]


def test_no_new_rule_searches_the_whole_page():
    """(mutation: write the account menu's rule from body again -> red.)"""
    found = {(path.name, selector) for path in CSS for selector in _found(path.read_text(encoding="utf-8"))}
    assert found == set(KNOWN), "new, or gone and still listed: " + str(sorted(found ^ set(KNOWN)))


@pytest.mark.parametrize("selector", [
    "body:has(.profile-menu.active) .toast-container", "html:has(.open) .x", "body.dark:has(.open) > .x",
    'html[data-ui="v2"] body:has(.open) .x', ":root:has(.open) .x", "*:has(.open) .x", ":has(.open) .x",
    "body:not(:has(.open)) .x",
])
def test_the_scan_sees_it_however_it_is_written(selector):
    assert _found("@media (max-width: 640px) { .a, " + selector + ", .b { top: 0 } }") == [selector]


@pytest.mark.parametrize("selector", [
    ".navbar:has(.profile-menu.active) ~ div .toast-container", "#rooms-status:has(> .rooms-opening)",
    "body:has(> .open) .x", "body .drop:has(input:focus-visible)", ".chat-shell:not(:has(.is-active)) .chat-main",
])
def test_a_rule_that_starts_lower_is_free(selector):
    assert _found(selector + " { top: 0 }") == []
