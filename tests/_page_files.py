"""The form of a /static address the shipped pages carry, kept in one place.

A test that checks a shipped page need not spell the cache query out, and the move from the dated ``?v=`` to the
content ``?h=`` touches this file, not each test. During the move either form is accepted here; ``scripts/sri.py``
and ``tests/test_sri.py`` alone say which form the pages are actually on.

Use :func:`script` / :func:`stylesheet` for a whole tag, :func:`at` / :func:`count` for a locator, :func:`strip`
to drop the query before a comparison, and :data:`QUERY` / :data:`INTEGRITY` to build a regex of your own when the
path carries an alternation or a character class.
"""
import re

#: One ``/static`` cache query: the dated buster (``?v=20261213a`` and the like) or the content checksum
#: (``?h=`` + 16 hex). Permissive on the value on purpose -- the one test that pins which form the shipped pages
#: actually carry lives in ``test_sri.py``, so no other test should.
QUERY = r"\?(?:v=[0-9A-Za-z.]+|h=[0-9a-f]{16})"

#: A script's or stylesheet's Subresource-Integrity attribute.
INTEGRITY = r'integrity="sha384-[A-Za-z0-9+/]+={0,2}"'


def script(name, *, integrity=True, defer=False):
    """A regex matching the shipped ``<script>`` tag that loads ``/static/js/<name>``.

    ``name`` is a plain file name or sub-path (``"app.js"``, ``"call-sounds/ring.js"``); pass a full ``/static/...``
    path to override the ``js/`` prefix. For an alternation or a character class in the path, build the regex
    yourself from :data:`QUERY` and :data:`INTEGRITY`.
    """
    path = name if name.startswith("/static/") else f"/static/js/{name}"
    out = rf'<script src="{re.escape(path)}{QUERY}"'
    if integrity:
        out += " " + INTEGRITY
    if defer:
        out += " defer"
    return out + "></script>"


def stylesheet(name, *, integrity=True):
    """A regex matching the shipped ``<link rel="stylesheet">`` that loads ``/static/css/<name>``."""
    path = name if name.startswith("/static/") else f"/static/css/{name}"
    tail = " " + INTEGRITY if integrity else ""
    return rf'<link rel="stylesheet" href="{re.escape(path)}{QUERY}"{tail}>'


def at(text, path):
    """The offset in ``text`` of ``path`` carrying its cache query -- the ``?v=``/``?h=`` form either way.

    Replaces ``text.index("/static/.../x.js?v=")`` in an ordering or locator check, and raises the same way when
    the reference is absent, so a missing file still fails the test.
    """
    m = re.search(re.escape(path) + QUERY, text)
    if m is None:
        raise ValueError(f"{path} with a cache query is not in the text")
    return m.start()


def count(text, path):
    """How many times ``path`` carrying a cache query appears in ``text``."""
    return len(re.findall(re.escape(path) + QUERY, text))


def strip(text):
    """``text`` with every ``/static`` cache query replaced by a bare ``?``, for a version-free comparison."""
    return re.sub(QUERY, "?", text)
