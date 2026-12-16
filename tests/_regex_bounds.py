"""What a compiled regular expression may repeat, read from the expression itself with Python's own regex parser.

A pattern kept linear on hostile input by a bounded scan (a window, not ``*``) is pinned here by its shape, which
does not change with how loaded the host is. A test that times the scan can only bound it loosely on a shared CPU,
so a window widened tenfold still finishes within that bound; its shape does not.
"""
import re
from re import _constants as C
from re import _parser

_REPEATS = (C.MAX_REPEAT, C.MIN_REPEAT, C.POSSESSIVE_REPEAT)

_CATEGORIES = {
    C.CATEGORY_SPACE: r"\s", C.CATEGORY_NOT_SPACE: r"\S",
    C.CATEGORY_DIGIT: r"\d", C.CATEGORY_NOT_DIGIT: r"\D",
    C.CATEGORY_WORD: r"\w", C.CATEGORY_NOT_WORD: r"\W",
}


def _tree(pattern):
    return _parser.parse(pattern.pattern, pattern.flags)


def _items(tree):
    """Every (op, argument) of a parsed expression, the ones nested in groups, branches and repeats included."""
    for op, av in tree:
        yield op, av
        for part in (av if isinstance(av, (tuple, list)) else (av,)):
            if isinstance(part, _parser.SubPattern):
                yield from _items(part)
            elif isinstance(part, list):                # a branch's alternatives
                for alternative in part:
                    if isinstance(alternative, _parser.SubPattern):
                        yield from _items(alternative)


def _repeats(pattern):
    """Each repeat of ``pattern``, as (most, body): most is None for one without an upper bound (``*``, ``+``,
    ``{n,}``)."""
    found = []
    for op, av in _items(_tree(pattern)):
        if op in _REPEATS:
            _least, most, body = av
            found.append((None if most == C.MAXREPEAT else most, body))
    return found


def bounds(pattern):
    """The upper bound of every repeat of ``pattern``, None for one without."""
    return [most for most, _body in _repeats(pattern)]


def _cases(char, ignore_case):
    return {char, char.lower(), char.upper()} if ignore_case else {char}


def _member_matches(op, av, char, ignore_case):
    """Whether one member of a character class matches ``char``; None for a member this does not read."""
    chars = _cases(char, ignore_case)
    if op is C.LITERAL:
        return any(ord(c) == av for c in chars)
    if op is C.RANGE:
        return any(av[0] <= ord(c) <= av[1] for c in chars)
    if op is C.CATEGORY and av in _CATEGORIES:
        return re.fullmatch(_CATEGORIES[av], char) is not None
    return None


def _item_matches(item, char, ignore_case):
    """Whether one parsed item matches the one character ``char``. True for an item this does not read (a group, a
    branch, a class member of another kind): a repeat of it counts as one that may run over anything."""
    op, av = item
    if op is C.LITERAL:
        return _member_matches(op, av, char, ignore_case)
    if op is C.NOT_LITERAL:
        return not _member_matches(C.LITERAL, av, char, ignore_case)
    if op is C.ANY:
        return True
    if op is C.IN:
        negate = bool(av) and av[0][0] is C.NEGATE
        found = [_member_matches(member_op, member_av, char, ignore_case)
                 for member_op, member_av in av if member_op is not C.NEGATE]
        if None in found:
            return True
        return any(found) != negate
    return True


def scans(pattern, text):
    """The upper bound (None for none) of each repeat of ``pattern`` that can run over every character of ``text``:
    on a long line made of ``text`` over and over, such a repeat goes on from each start to the end of the line
    unless it is bounded, and the pattern is then quadratic in the line's length."""
    ignore_case = bool(pattern.flags & re.IGNORECASE)
    found = []
    for most, body in _repeats(pattern):
        single = len(body) == 1
        if not single or all(_item_matches(body[0], char, ignore_case) for char in text):
            found.append(most)
    return found


def _leads_with_a_run(tree):
    for op, av in tree:
        if op is C.AT:                                  # a boundary or an anchor matches no character
            continue
        if op in _REPEATS:
            most = av[1]
            return most == C.MAXREPEAT or most > 1
        if op is C.SUBPATTERN:
            return _leads_with_a_run(av[-1])
        if op is C.ATOMIC_GROUP:
            return _leads_with_a_run(av)
        if op is C.BRANCH:
            return any(_leads_with_a_run(alternative) for alternative in av[1])
        return False
    return False


def leads_with_a_run(pattern):
    """Whether ``pattern`` can start with a run of more than one character, in any of its alternatives: such a run is
    scanned from every start of a long line, where a pattern that starts with a fixed character or word fails at
    once."""
    return _leads_with_a_run(_tree(pattern))
