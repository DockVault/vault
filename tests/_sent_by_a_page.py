"""What a page sent, for a test that looks through it for words that must not leave the page.

A call's messages carry random letters: its keys and what is sealed with them (base64), and in a connection's
description its name and password and the name of its sound. By chance a few letters in a row are a short word there.
So a short word is looked for in everything else: every JSON name, every other value and the address. A longer one is
looked for in all of it, for chance makes none.

Its own test: tests/test_sent_by_a_page.py.
"""
import re

# The name and password a connection is reached by (RFC 8839), in the description and beside each address in it, and the
# name the browser gives what it sends (the cname of RFC 8834).
_CONNECTION = re.compile(r"(\bice-(?:ufrag|pwd):|\bufrag |\bcname:)[A-Za-z0-9+/]+")
# A long run of the letters of base64. One of words alone has no digit and no two capitals beside each other; random
# letters as long as this practically always have one.
_RUN = re.compile(r"[A-Za-z0-9+/]{20,}")
_NOT_WORDS = re.compile(r"[0-9+]|[A-Z]{2}")
SHORT = 5


def without_random(text):
    """``text``, an address and the body sent to it, without the random letters in it."""
    plain = _CONNECTION.sub(r"\1", text)
    return _RUN.sub(lambda run: "" if _NOT_WORDS.search(run.group()) else run.group(), plain)


def with_a_word_of(words, texts):
    """The ``texts`` that hold one of ``words``, also inside another word, whatever the capitals."""
    def holds(text):
        whole, plain = text.lower(), without_random(text).lower()
        return any(word.lower() in (plain if len(word) <= SHORT else whole) for word in words)
    return [text for text in texts if holds(text)]
