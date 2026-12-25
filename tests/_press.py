"""A press with the mouse, during which the page goes on.

A press is a click only where it ends on what it began on. Every browser gives no click where the button was replaced
by another one meanwhile, or moved away; Safari gives none where only the words under the pointer were written again,
the same words too. So a test asks for both: that the click came, and that what was under the pointer is what still
is. So a test in another browser notices what only Safari's people would."""

WATCH = """() => {
    if (window.pressWatched) return;
    window.pressWatched = true;
    window.addEventListener('mousedown', (e) => {
        const text = document.caretRangeFromPoint ? document.caretRangeFromPoint(e.clientX, e.clientY)
            : document.caretPositionFromPoint(e.clientX, e.clientY);
        window.press = { on: e.target, text: text && (text.startContainer || text.offsetNode), clicked: false };
    }, true);
    window.addEventListener('click', (e) => {
        const on = window.press && window.press.on;                 // one that takes the pointer gets the click itself
        if (!on) return;
        if (on.contains(e.target) || (e.target.matches('button') && e.target.contains(on))) window.press.clicked = true;
    }, true);
}"""


def press(page, control, meanwhile=None, x=None):
    """The mouse goes down on ``control`` (``x`` from its left edge, else in its middle), ``meanwhile`` happens, and it
    comes up. True where that was a click and what it began on stood there the whole time."""
    page.evaluate(WATCH)
    control.scroll_into_view_if_needed()
    box = None
    while box != (now := control.bounding_box()):               # what is above it may still be coming in
        box = now
        page.wait_for_timeout(150)
    at = [box["x"] + (box["width"] / 2 if x is None else x), box["y"] + box["height"] / 2]
    before = control.evaluate("""(it, at) => { const is = document.elementFromPoint(...at);
        return it.contains(is) ? '' : is ? is.outerHTML.slice(0, 200) : 'nothing'; }""", at)
    assert not before, f"this is before it: {before}"
    page.mouse.move(*at)
    page.mouse.down()
    if meanwhile:
        meanwhile()
    page.wait_for_timeout(250)
    stayed = page.evaluate("() => press.on.isConnected && (!press.text || press.text.isConnected)")
    page.mouse.up()
    page.wait_for_timeout(50)
    return stayed and page.evaluate("() => press.clicked")
