"""The form of a /static address the shipped pages carry, kept in one place.

A test that checks a shipped page need not spell the query out. That the checksum in it is the file's own is checked by
``tests/test_sri.py``.

Use :func:`script` / :func:`stylesheet` for a whole tag, :func:`address` for the one address a file has now,
:func:`at` / :func:`count` for a locator, :func:`strip` to drop the query before a comparison, and :data:`QUERY` /
:data:`INTEGRITY` to build a regex of your own when the path carries an alternation or a character class.
"""
import hashlib
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent

#: The query of a ``/static`` address: the file's checksum, ``?h=`` and 16 hex.
QUERY = r"\?h=[0-9a-f]{16}"

#: A script's or stylesheet's Subresource-Integrity attribute.
INTEGRITY = r'integrity="sha384-[A-Za-z0-9+/]+={0,2}"'


def address(path):
    """The address a page gives the file at ``path`` (``/static/...``): with the checksum of what it holds."""
    return f"{path}?h={hashlib.sha384((_ROOT / path.lstrip('/')).read_bytes()).hexdigest()[:16]}"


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
    """The offset in ``text`` of ``path`` carrying its query. It raises where ``path`` is absent, as ``index`` does."""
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
