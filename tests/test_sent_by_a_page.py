"""What tests/_sent_by_a_page.py leaves of what a page sent: the words of a reading are found wherever they stand, and
the random letters of a call, which can hold a short word by chance, are not taken for one. Offline."""
import base64
import json
import random

import pytest

from _sent_by_a_page import with_a_word_of

pytestmark = pytest.mark.unit

WORDS = ("roundTripTime", "fractionLost", "qualityLimitationReason", "availableOutgoingBitrate", "jitter",
         "freezeCount", "struggling", "poor")


def _offer(half, name="aB3x", password="k9Zq0sT7vWn2LmQ4rXy8Hc1D", sound="L5yf8x/02CnZOscB", **more):
    """A call's message to the other person, as static/js/calls.js posts it."""
    sdp = "\r\n".join(["v=0", "o=- 4611731400430051336 2 IN IP4 127.0.0.1", "s=-", "t=0 0",
                       "a=msid-semantic: WMS 5c1f7d9e-3b8a-4d2f-9e61-0a7b8c9d0e1f", "m=audio 9 UDP/TLS/RTP/SAVPF 111",
                       f"a=ice-ufrag:{name}", f"a=ice-pwd:{password}", "a=ice-options:trickle",
                       "a=fingerprint:sha-256 " + ":".join(["4A"] * 32), "a=rtpmap:111 opus/48000/2",
                       f"a=ssrc:1877511370 cname:{sound}",
                       f"a=candidate:1 1 udp 2122260223 10.0.0.5 50001 typ host ufrag {name} network-id 1", ""])
    return json.dumps({"data": {"type": "offer", "sdp": sdp, "key": {"number": 1, "half": half}, **more}})


def _half(rng, size=1665):
    return base64.b64encode(rng.randbytes(size)).decode()


def _holding(words, texts):
    """The control: what a search through everything that was sent finds."""
    return [text for text in texts if any(word.lower() in text.lower() for word in words)]


def test_random_letters_that_hold_a_word_are_not_taken_for_it():
    rng = random.Random(43)
    half = _half(rng)
    posts = [_offer(half[:at] + "pOoR" + half[at + 4:]) for at in range(0, len(half) - 4, 37)]
    posts += [_offer(half, name="pOoR"), _offer(half, password="k9ZqpOoRvWn2LmQ4rXy8Hc1D"),
              _offer(half, sound="L5yf8xpOoRnZOscB")]
    posts += [_offer(half, sealed=_half(rng, size)[:-8] + "poor/A==") for size in (60, 61, 64, 90)]
    assert _holding(WORDS, posts) == posts
    assert with_a_word_of(WORDS, posts) == []


def test_no_word_is_found_in_thousands_of_random_keys():
    rng = random.Random(44)
    posts = [_offer(_half(rng), name=_half(rng, 3), password=_half(rng, 18), sound=_half(rng, 12))
             for _ in range(3000)]
    assert _holding(WORDS, posts), "by chance some of them hold one"
    assert with_a_word_of(WORDS, posts) == []


@pytest.mark.parametrize("word", WORDS)
def test_a_reading_that_was_sent_is_found_wherever_it_stands(word):
    half = _half(random.Random(45))
    for more in ({word: 0.8}, {"why": word}, {"why": word.capitalize()}, {"stats": {f"{word}Now": 1}},
                 {"said": f"Your connection is {word}."}, {"report": json.dumps({"id": "RI1", word: 0.8})},
                 {f"last_{word}_at": 17}, {"id": f"outbound-rtp-video-{word}-1234567"}):
        assert with_a_word_of(WORDS, [_offer(half, **more)]), more
    said = _offer(half).replace("a=ice-options:trickle", f"a=ice-options:trickle\\r\\na=x-{word}:1")
    assert with_a_word_of(WORDS, [said]), "a line of the description"
    assert with_a_word_of(WORDS, [f"http://vault.test/api/calls?how={word}&n=1 "]), "the address"


def test_a_longer_word_is_found_even_beside_random_letters():
    half = _half(random.Random(46))
    for word in (w for w in WORDS if w != "poor"):
        assert with_a_word_of(WORDS, [_offer(half[:200] + word + half[200:])]), word
