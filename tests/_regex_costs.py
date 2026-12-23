"""How long a pattern takes as a text grows, on texts made of the pattern itself.

A pattern is slow on what it nearly takes: its own words again and again, a run of what one of its repeats takes, a
beginning without the end. Those texts are made here from the parsed pattern, so that nobody has to think of them, and
the pattern is timed on them at growing lengths. ``worst`` answers with the slowest.
"""
import re
import sys
import time
from re import _constants as C
from re import _parser
from typing import NamedTuple

from _regex_bounds import _CATEGORIES, _REPEATS

SHORT, LONG = 2_000, 16_000          # eight times as long: eight times the time in proportion, 64 times by the square
TOO_LONG = 0.2                       # seconds: no longer text is tried after one that took this long
_LADDER = (12, 16, 20, 24, 28, 32, 48, 64, 128, 400)
_SAMPLES = {C.CATEGORY_DIGIT: "1", C.CATEGORY_SPACE: " ", C.CATEGORY_WORD: "a", C.CATEGORY_NOT_SPACE: "a",
            C.CATEGORY_NOT_DIGIT: "a", C.CATEGORY_NOT_WORD: "-"}


class Cost(NamedTuple):
    seconds: float      # for LONG characters, or for the length at which it was given up
    times: float        # as long as for SHORT characters
    text: tuple         # what the text was made of: its beginning, what is repeated, its end
    given_up: bool

    @property
    def in_proportion(self) -> bool:
        return not self.given_up and (self.seconds < 0.01 or self.times < 28)


# --------------------------------------------------------------------------- texts made of a pattern

def _one_of(members, pick: int) -> str:
    if members and members[0][0] is C.NEGATE:
        inside = "".join(re.escape(chr(av)) if op is C.LITERAL else _CATEGORIES.get(av, "") if op is C.CATEGORY
                         else f"{re.escape(chr(av[0]))}-{re.escape(chr(av[1]))}" for op, av in members[1:])
        taken = [c for c in "aA0?=/<>&\"' -.:;@%(\n\t" if re.match(f"[^{inside}]", c)]
    else:
        taken = []
        for op, av in members:
            taken += [chr(av)] if op is C.LITERAL else [chr(av[0]), chr(av[1])] if op is C.RANGE else [
                _SAMPLES.get(av, "a")]
    return taken[pick % len(taken)] if taken else "a"


def _sample(tree, pick: int = 0) -> str:
    """A short text the expression takes; ``pick`` chooses among the members of a class and the branches."""
    out = []
    for op, av in tree:
        if op is C.LITERAL:
            out.append(chr(av))
        elif op is C.NOT_LITERAL:
            out.append("a" if av != ord("a") else "b")
        elif op is C.ANY:
            out.append("a")
        elif op is C.IN:
            out.append(_one_of(av, pick))
        elif op in _REPEATS:
            out.append(_sample(av[2], pick) * max(1, min(av[0], 40)))
        elif op is C.SUBPATTERN:
            out.append(_sample(av[-1], pick))
        elif op is C.ATOMIC_GROUP:
            out.append(_sample(av, pick))
        elif op is C.BRANCH:
            out.append(_sample(av[1][pick % len(av[1])], pick))
    return "".join(out)


def _pieces(tree, found: set, before: str = "") -> None:
    """What stands in the expression, each with what comes before it: every word, class, branch and repeated part."""
    items, word, first = list(tree), "", 0
    for place, (op, av) in enumerate(items):
        if op is C.LITERAL:
            first = first if word else place
            word += chr(av)
            continue
        if word:
            found.add((_before(before, items[:first]), word))
            word = ""
        came = _before(before, items[:place])
        if op in _REPEATS:
            found.update((came, _sample(av[2], pick)) for pick in range(6))
            _pieces(av[2], found, came)
        elif op is C.SUBPATTERN:
            _pieces(av[-1], found, came)
        elif op is C.ATOMIC_GROUP:
            _pieces(av, found, came)
        elif op is C.BRANCH:
            for branch in av[1]:
                _pieces(branch, found, came)
                found.add((came, _sample(branch)))
        elif op in (C.ASSERT, C.ASSERT_NOT):
            _pieces(av[1], found, came)
        elif op is C.IN:
            found.update((came, _one_of(av, pick)) for pick in range(4))
    if word:
        found.add((_before(before, items[:first]), word))


def _before(before: str, items: list) -> str:
    return before if len(before) > 200 else before + _sample(items)


def texts_of(pattern) -> set:
    """(beginning, what is repeated, end) of each text to try: the pieces, two short ones in turn and the whole, each
    alone and after what comes before it, with an end the pattern takes and one it does not."""
    source = pattern.pattern if isinstance(pattern.pattern, str) else pattern.pattern.decode("latin-1")
    tree = _parser.parse(source, pattern.flags & ~re.UNICODE)
    found: set = set()
    _pieces(tree, found)
    wholes = {_sample(tree, pick) for pick in range(4)}
    short = sorted({piece for _, piece in found if len(piece) <= 12})[:14]
    repeated = {*found, *(("", piece) for _, piece in found), *(("", before + piece) for before, piece in found),
                *(("", piece + before) for before, piece in found), *(("", a + b) for a in short for b in short),
                *(("", whole) for whole in wholes), *(("", whole[:-1]) for whole in wholes)}
    return {(before[:200], again, end) for before, again in repeated if again for end in ("", "\x01", "!")}


def made(text: tuple, length: int) -> str:
    before, again, end = text
    return (before + again * (length // len(again) + 1))[:length - len(end)] + end


# --------------------------------------------------------------------------- the time a pattern takes

def _asked(pattern, at_the_start: bool):
    def ask(text: str) -> None:
        if isinstance(pattern.pattern, bytes):
            text = text.encode("latin-1", "replace")
        if at_the_start:
            pattern.match(text)
            pattern.fullmatch(text)
        else:
            for _ in pattern.finditer(text):
                pass
    return ask


# This thread's own time on the processor, so that what else the machine does is not counted. Windows counts it in steps
# of 16 ms, too long for this: there it is the clock.
_now = time.perf_counter if sys.platform == "win32" else time.thread_time


def _seconds(ask, text: str, tries: int = 1) -> float:
    """The shortest of ``tries``: another process on the machine can only make one longer."""
    best = None
    for _ in range(tries):
        began = _now()
        ask(text)
        took = _now() - began
        best = took if best is None else min(best, took)
        if took > TOO_LONG:
            break
    return best


def worst(pattern, at_the_start: bool = False, longest: int = LONG) -> Cost:
    """The slowest text of ``pattern``, the texts that take longest while short tried at the full length.
    ``at_the_start``: asked with match and fullmatch alone, and not looked for along the text."""
    ask, first = _asked(pattern, at_the_start), []
    for text in texts_of(pattern):
        for length in _LADDER:
            took = _seconds(ask, made(text, length))
            if took > TOO_LONG and _seconds(ask, made(text, length)) > TOO_LONG:
                return Cost(took, float("inf"), text, True)
        first.append((took, text))
    second = [(_seconds(ask, made(text, min(SHORT, longest)), 2), text) for _, text in sorted(first, reverse=True)[:24]]
    found = Cost(0.0, 1.0, ("", "a", ""), False)
    for _, text in sorted(second, reverse=True)[:6]:
        short = _seconds(ask, made(text, min(SHORT, longest)), 5)
        length = min(SHORT, longest)
        while True:
            took = _seconds(ask, made(text, length), 3)
            if took > TOO_LONG or length >= longest:
                break
            length = min(2 * length, longest)
        cost = Cost(took, took / max(short, 1e-6), text, took > TOO_LONG)
        if (cost.given_up, not cost.in_proportion, cost.seconds) > (found.given_up, not found.in_proportion,
                                                                    found.seconds):
            found = cost
    return found
