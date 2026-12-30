"""What a page sent, for a test that looks through it for words that must not leave the page.

A call's messages carry random letters: its keys and what is sealed with them (base64), and the name and password of a
connection in its description. By chance a few letters in a row are a short word there. Everything else is the page's
own words: every JSON name, every other value and the address.

Its own test: tests/test_sent_by_a_page.py.
"""
import re

# The name and password a connection is reached by (RFC 8839), in the description and beside each address in it.
_CONNECTION = re.compile(r"(\bice-(?:ufrag|pwd):|\bufrag )[A-Za-z0-9+/]+")
# A long run without a break. One of words alone has no digit and no two capitals beside each other, as the name of a
# reading has none ("availableOutgoingBitrate"); random letters as long as this practically always have one.
_RUN = re.compile(r"[A-Za-z0-9+/_-]{20,}")
_NOT_WORDS = re.compile(r"[0-9+]|[A-Z]{2}")


def without_random(posted):
    """``posted``, the body of a request, without the random letters in it."""
    plain = _CONNECTION.sub(r"\1", posted or "")
    return _RUN.sub(lambda run: "" if _NOT_WORDS.search(run.group()) else run.group(), plain)


def with_a_word_of(words, texts):
    """The ``texts`` that hold one of ``words``, also inside another word, whatever the capitals."""
    return [text for text in texts if any(word.lower() in text.lower() for word in words)]
