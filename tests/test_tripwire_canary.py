"""The decoys' values and the search of a response for them (app/core/tripwire_canary.py).

  * the key and the tokens are the ones the derivation states, frozen, and computed again here by a reference
    written from RFC 5869 and RFC 2104 with the standard library alone;
  * a token is found in each encoding, wherever it sits in the encoded bytes, and the hit names its encoding;
  * a near miss, another decoy, another key, an epoch no longer armed and random bytes are not found;
  * a body cut in two at every offset, or read in pieces of any size, is found once, in the piece where the token ends;
  * the epochs before the current one stay armed for the grace period, and no longer;
  * nothing the module does writes a token to a log, the error output, a repr or an error's message.
"""
import ast
import base64
import hashlib
import hmac
import logging
import random
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import tripwire  # noqa: E402
from app.core import tripwire_canary as C  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

SECRET = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="     # a well-formed Fernet key of the bytes 0 to 31
OTHER_SECRET = "HxwdGhsYGRYXFBUSExAREA4PDA0KCwgJBgcEBQIDAAE="

# Derived from SECRET by the code as first written. A change here changes every decoy already put in place.
KEY = "9615b56a4cfe3cf1e24f87873a0abb786237acf60bd3a6fb20c121e6b2a74fae"
TOKENS = {
    ("example", 1): "7b7dc7a09e142cf3d719cdd2c11bd835",
    ("example", 2): "a5ab7d1c268caef36be26de98b083168",
    ("another-decoy", 1): "0300041682280b87e8739df834870e0d",
    ("d.3_x", 7): "782d09415cff1e53b42948a3de0bb918",
}
IDS = ("example", "another-decoy")

# Bytes around a token, chosen so the encodings around it hold "+", "/", "-" and "_".
AROUND = bytes([0xfb, 0xff, 0xbe, 0x00, 0x3e, 0xff, 0xfc, 0x10, 0x7f, 0xfe])


def _hkdf_sha256(ikm: bytes, info: bytes, length: int, salt: bytes = b"") -> bytes:
    """RFC 5869 with HMAC-SHA256, written apart from the code under test."""
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _reference_token(secret: str, decoy_id: str, epoch: int) -> str:
    key = _hkdf_sha256(secret.encode("utf-8"), b"dockvault/canary-key/v1", 32)
    message = b"dockvault/canary/v1/" + f"{decoy_id}/{epoch}".encode("ascii")
    return hmac.new(key, message, hashlib.sha256).hexdigest()[:32]


def _key():
    return C.decoy_key(SECRET)


def _matcher(**kw):
    kw.setdefault("now", 1_000_000.0)
    return C.matcher(IDS, kw.pop("current", 1), kw.pop("retired", None), secret=kw.pop("secret", SECRET), **kw)


def _token(decoy_id="example", epoch=1, secret=SECRET) -> bytes:
    return C.token(decoy_id, epoch, C.decoy_key(secret)).encode("ascii")


# --------------------------------------------------------------------------- the derivation

def test_the_reference_is_rfc_5869():
    """The reference HKDF gives RFC 5869's own answer (Appendix A, test case 1)."""
    okm = _hkdf_sha256(bytes([0x0b]) * 22, bytes(range(0xf0, 0xfa)), 42, salt=bytes(range(13)))
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")


def test_the_key_and_the_tokens_are_the_frozen_ones_and_the_references():
    assert C.decoy_key(SECRET).hex() == KEY
    assert _hkdf_sha256(SECRET.encode(), b"dockvault/canary-key/v1", 32).hex() == KEY
    for (decoy_id, epoch), value in TOKENS.items():
        assert C.token(decoy_id, epoch, _key()) == value
        assert _reference_token(SECRET, decoy_id, epoch) == value


def test_the_key_is_encryption_keys_by_default_and_there_must_be_one(monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "encryption_key", SECRET)
    assert C.decoy_key() == bytes.fromhex(KEY)
    for empty in ("", "   ", None):
        monkeypatch.setattr(settings, "encryption_key", empty)
        with pytest.raises(C.DecoyKeyUnavailable):
            C.decoy_key()
        with pytest.raises(C.DecoyKeyUnavailable):
            C.matcher(IDS, 1)
    with pytest.raises(C.DecoyKeyUnavailable):
        C.decoy_key("")


def test_each_decoy_epoch_and_key_has_a_token_of_its_own():
    seen = {C.token(d, e, C.decoy_key(s)) for d in ("example", "example2", "another-decoy") for e in (1, 2, 10)
            for s in (SECRET, OTHER_SECRET)}
    assert len(seen) == 18
    assert all(len(t) == 32 and set(t) <= set("0123456789abcdef") for t in seen)
    # An id holds no "/", so "a/1" + "/2" can never read as another id's epoch.
    with pytest.raises(ValueError):
        C.token("example/1", 2, _key())


@pytest.mark.parametrize("bad", ["Example", "", "has space", "a/b", "-starts-with-a-dash", "x" * 41,
                                 "0123456789abcdef0123", "aaaaaaaaaa1111111111bbbbb", 7, None, b"example"])
def test_an_id_a_detection_could_not_record_is_refused(bad):
    with pytest.raises(ValueError):
        C.token(bad, 1, _key())
    with pytest.raises(ValueError):
        C.matcher([bad], 1, secret=SECRET)


def test_every_id_these_tests_use_is_one_a_detection_records_whole():
    for decoy_id in {d for d, _ in TOKENS} | set(IDS):
        assert tripwire.filter_evidence({"decoy_id": decoy_id}, strict=True) == ({"decoy_id": decoy_id}, 0)


@pytest.mark.parametrize("bad", [0, -1, True, 1.0, "1", None, C.MAX_EPOCH + 1])
def test_an_epoch_that_is_no_whole_number_from_one_is_refused(bad):
    with pytest.raises(ValueError):
        C.token("example", bad, _key())
    with pytest.raises(ValueError):
        C.armed_epochs(bad)


def test_a_key_of_another_length_is_refused():
    for bad in (b"", bytes(31), bytes(33), KEY, bytearray(32)):
        with pytest.raises(ValueError):
            C.token("example", 1, bad)


# --------------------------------------------------------------------------- the encodings

def _escaped(text: str) -> str:
    return "".join("\\u%04x" % ord(c) for c in text)


def _bodies(token: bytes):
    """(encoding expected, body) for the token in every encoding, at every place in its group, built here with the
    standard library and not with the code under test."""
    for k in range(len(AROUND) + 1):
        before, after = AROUND[:k], AROUND[k:]
        yield "raw", before + token + after
        yield "upper", before + token.upper() + after
        yield "hex", (before + token + after).hex().encode()
        yield "hex", (before + token + after).hex().upper().encode()
        yield "json-escape", _escaped((before + token + after).decode("latin-1")).encode()
        yield "json-escape", b'{"v": "' + _escaped(token.decode()).encode() + b'"}'
        # The needle is the encoding of the token's bytes from the first place a group starts.
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            yield f"base64-{(3 - k % 3) % 3}", encode(before + token + after)
        yield f"base32-{(5 - k % 5) % 5}", base64.b32encode(before + token + after)


def test_every_encoding_is_found_at_every_place_and_named():
    matcher = _matcher()
    tried = set()
    for decoy_id in IDS:
        token = _token(decoy_id)
        for encoding, body in _bodies(token):
            assert matcher.scan(body) == C.Hit(decoy_id, 1, encoding), (decoy_id, encoding, len(body))
            tried.add(encoding)
    assert tried == {name for name, _ in C.ENCODINGS}
    assert [name for name, _ in C.ENCODINGS] == ["raw", "upper", "base64-0", "base64-1", "base64-2", "hex",
                                                 "base32-0", "base32-1", "base32-2", "base32-3", "base32-4",
                                                 "json-escape"]


def test_each_token_gives_one_needle_for_each_encoding():
    for (decoy_id, epoch) in TOKENS:
        made = C.needles(decoy_id, epoch, _key())
        assert [n.hit for n in made] == [C.Hit(decoy_id, epoch, name) for name, _ in C.ENCODINGS]
        assert len({n.value for n in made}) == len(made)
        assert min(len(n.value) for n in made) == 32 and max(len(n.value) for n in made) == 96


def test_a_needle_the_same_bytes_as_another_is_kept_once(monkeypatch):
    """A token of decimal digits only (about one in three million) is its own upper case: one needle, named by the
    first encoding that makes it."""
    digits = "0123456789" * 3 + "01"
    monkeypatch.setattr(C, "token", lambda decoy_id, epoch, key: digits)
    made = C.needles("example", 1, _key())
    assert [n.hit.encoding for n in made] == [name for name, _ in C.ENCODINGS if name != "upper"]
    matcher = C.Matcher(made)
    assert len(matcher) == len(made)
    assert matcher.scan(digits.upper().encode()) == C.Hit("example", 1, "raw")
    first, second = C.Hit("example", 1, "raw"), C.Hit("another-decoy", 2, "hex")
    assert len(C.Matcher([C.Needle(b"x" * 20, first), C.Needle(b"x" * 20, second)])) == 1
    assert C.Matcher([C.Needle(b"x" * 20, first), C.Needle(b"x" * 20, second)]).scan(b"x" * 20) == first


def test_the_base64_of_any_hex_digits_holds_no_plus_and_no_slash():
    """Every group of three hex digits: so every base64 needle is its URL-safe one too."""
    digits = b"0123456789abcdef"
    for a in digits:
        for b in digits:
            for c in digits:
                encoded = base64.b64encode(bytes([a, b, c]))
                assert b"+" not in encoded and b"/" not in encoded
    for needle in C.needles("example", 1, _key()):
        if needle.hit.encoding.startswith("base64"):
            raw = base64.b64decode(needle.value)
            assert base64.urlsafe_b64encode(raw) == needle.value


# --------------------------------------------------------------------------- what is not found

def _near_misses(token: bytes):
    """The token with one character changed, at a place every needle holds, in every encoding."""
    changed = token[:8] + (b"0" if token[8:9] != b"0" else b"1") + token[9:]
    yield from (body for _, body in _bodies(changed))


def test_a_near_miss_is_not_found_in_any_encoding():
    matcher = _matcher()
    for decoy_id in IDS:
        for body in _near_misses(_token(decoy_id)):
            assert matcher.scan(body) is None


def test_a_token_of_another_decoy_key_or_epoch_is_not_found():
    matcher = _matcher(current=2, retired={1: 1_000_000.0 - C.GRACE_SECONDS})
    for token in (_token("not-a-decoy-here"), _token("example", secret=OTHER_SECRET), _token("example", 1),
                  _token("example", 3)):
        for _, body in _bodies(token):
            assert matcher.scan(body) is None
    for _, body in _bodies(_token("example", 2)):
        assert matcher.scan(body) is not None


def test_random_bytes_and_text_are_not_found():
    matcher = _matcher()
    rng = random.Random(11)
    noise = rng.randbytes(1 << 20)
    assert matcher.scan(noise) is None
    for text in (noise.hex().encode(), base64.b64encode(noise), base64.b32encode(noise[:65536]),
                 _escaped(noise[:4096].hex()).encode()):
        assert matcher.scan(text) is None


# --------------------------------------------------------------------------- a body read in pieces

def _read_in_pieces(matcher, pieces):
    hits, tail = [], b""
    for piece in pieces:
        hit = matcher.scan(piece, tail)
        if hit is not None:
            hits.append(hit)
        tail = matcher.carry(piece, tail)
    return hits


def _one_body_for_each_encoding(decoy_id="example"):
    chosen = {}
    for encoding, body in _bodies(_token(decoy_id)):
        chosen.setdefault(encoding, body)
    return chosen


def test_a_body_cut_in_two_at_every_offset_is_found_once():
    matcher = _matcher()
    assert matcher.tail_length == 95      # the json-escape needle, 96 bytes, less one
    for encoding, body in _one_body_for_each_encoding().items():
        for cut in range(len(body) + 1):
            hits = _read_in_pieces(matcher, (body[:cut], body[cut:]))
            assert hits == [C.Hit("example", 1, encoding)], (encoding, cut)


def test_a_token_cut_with_one_byte_in_the_second_piece_is_found():
    """The longest needle, all but its last byte in the first piece: the tail must keep all of them."""
    matcher = _matcher()
    longest = max(C.needles("example", 1, _key()), key=lambda n: len(n.value))
    body = b"x" * 300 + longest.value + b"y" * 10
    end = 300 + len(longest.value)
    assert _read_in_pieces(matcher, (body[:end - 1], body[end - 1:])) == [longest.hit]
    assert _read_in_pieces(matcher, (body[:end - 1], body[end - 1:end], body[end:])) == [longest.hit]


@pytest.mark.parametrize("size", [1, 2, 3, 5, 31, 95, 96, 97, 4096])
def test_a_body_read_in_pieces_of_any_size_is_found_once(size):
    matcher = _matcher()
    for encoding, body in _one_body_for_each_encoding("another-decoy").items():
        body = b"z" * 50 + body + b"z" * 50
        pieces = [body[i:i + size] for i in range(0, len(body), size)]
        assert _read_in_pieces(matcher, pieces) == [C.Hit("another-decoy", 1, encoding)], (encoding, size)


def test_two_tokens_in_one_body_read_in_pieces_are_each_found():
    matcher = _matcher()
    body = b"a" * 40 + _token("example") + b"b" * 200 + base64.b64encode(b"q" + _token("another-decoy")) + b"c"
    for size in (1, 7, 64, 200):
        pieces = [body[i:i + size] for i in range(0, len(body), size)]
        assert _read_in_pieces(matcher, pieces) == [C.Hit("example", 1, "raw"),
                                                    C.Hit("another-decoy", 1, "base64-2")]


def test_a_longer_tail_than_kept_is_read_as_its_end_only():
    matcher = _matcher()
    token = _token("example")
    # A tail that holds the whole token long before its end: the token was found with its own piece already.
    assert matcher.scan(b"next", token + b"q" * 200) is None
    assert matcher.scan(token[-5:] + b"next", b"q" * 200 + token[:-5]) == C.Hit("example", 1, "raw")


def test_a_matcher_reads_bytes_of_any_kind_and_nothing_else():
    matcher = _matcher()
    token = _token("example")
    for kind in (bytes, bytearray, memoryview):
        assert matcher.scan(kind(token)) == C.Hit("example", 1, "raw")
        assert matcher.scan(kind(token[16:]), kind(token[:16])) == C.Hit("example", 1, "raw")
        assert matcher.carry(kind(b"abc"), kind(b"x" * 200)) == (b"x" * 200 + b"abc")[-95:]
    with pytest.raises(TypeError):
        matcher.scan(token.decode())
    with pytest.raises(TypeError):
        C.Matcher([b"not a needle"])


def test_a_matcher_of_no_needles_finds_nothing():
    matcher = C.Matcher([])
    assert len(matcher) == 0 and matcher.tail_length == 0
    assert matcher.scan(_token("example"), b"anything") is None
    assert matcher.carry(b"abc", b"def") == b""


# --------------------------------------------------------------------------- epochs

NOW = 1_000_000.0


def test_the_current_epoch_is_always_armed():
    assert C.armed_epochs(1, now=NOW) == (1,)
    assert C.armed_epochs(5, {}, now=NOW) == (5,)


def test_an_earlier_epoch_stays_armed_for_the_grace_period_and_no_longer():
    grace = C.GRACE_SECONDS
    assert grace == 90 * 24 * 3600
    retired = {1: NOW - grace - 1, 2: NOW - grace, 3: NOW - grace + 1, 4: NOW - 10}
    assert C.armed_epochs(5, retired, now=NOW) == (5, 4, 3)
    assert C.armed_epochs(5, retired, now=NOW, grace_seconds=grace + 2) == (5, 4, 3, 2, 1)
    assert C.armed_epochs(5, retired, now=NOW, grace_seconds=0) == (5,)
    # A rotation the clock has not reached yet (the clock was set back) keeps it armed.
    assert C.armed_epochs(5, {4: NOW + 3600}, now=NOW) == (5, 4)


def test_an_entry_that_is_no_earlier_epoch_is_passed_over():
    retired = {5: NOW, 6: NOW, 0: NOW, -1: NOW, "3": NOW, 2: "yesterday", 1: None, 4: True, 3: NOW}
    assert C.armed_epochs(5, retired, now=NOW) == (5, 3)
    assert C.armed_epochs(5, {True: NOW}, now=NOW) == (5,)
    assert C.armed_epochs(5, {2.0: NOW}, now=NOW) == (5,)
    assert C.armed_epochs(5, None, now=NOW) == (5,)


def test_the_matcher_looks_for_every_armed_epoch_only():
    retired = {1: NOW - C.GRACE_SECONDS - 1, 2: NOW - 60}
    matcher = _matcher(current=3, retired=retired, now=NOW)
    assert len(matcher) == len(IDS) * 2 * len(C.ENCODINGS)
    assert matcher.scan(_token("example", 3)) == C.Hit("example", 3, "raw")
    assert matcher.scan(_token("another-decoy", 2)) == C.Hit("another-decoy", 2, "raw")
    assert matcher.scan(_token("example", 1)) is None


# --------------------------------------------------------------------------- no token in a log

def _values(secret=SECRET):
    key = C.decoy_key(secret)
    values = {key.hex(), key.decode("latin-1")}
    for decoy_id in IDS:
        for epoch in (1, 2):
            values.add(C.token(decoy_id, epoch, key))
            values.update(n.value.decode("ascii") for n in C.needles(decoy_id, epoch, key))
    return values


def test_nothing_the_module_does_writes_a_token_to_a_log_or_the_error_output(caplog, capsys):
    caplog.set_level(logging.DEBUG)
    key = _key()
    shown = []
    matcher = _matcher(current=2, retired={1: NOW})
    shown.append(repr(matcher))
    for decoy_id in IDS:
        for epoch in (1, 2):
            value = C.token(decoy_id, epoch, key)
            for needle in C.needles(decoy_id, epoch, key):
                shown += [repr(needle), str(needle), repr([needle]), str(needle.hit)]
            hit = matcher.scan(value.encode())
            shown += [repr(hit), str(hit)]
            for wrong, args in ((C.token, (value, 1, key)), (C.token, (decoy_id, 1, value.encode() + b"!")),
                                (C.matcher, ([value], 1)), (matcher.scan, (value,)),
                                (C.Matcher, ([value.encode()],))):
                with pytest.raises((ValueError, TypeError)) as raised:
                    wrong(*args)
                shown.append(str(raised.value))
    captured = capsys.readouterr()
    written = "\n".join([caplog.text, captured.out, captured.err] + shown)
    leaked = [v for v in _values() if v in written]
    assert not leaked, "a token or a needle was written out"


def test_the_module_has_no_way_to_write_a_log():
    tree = ast.parse((ROOT / "app" / "core" / "tripwire_canary.py").read_text(encoding="utf-8"))
    modules = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    modules |= {node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert "hmac" in modules and "app.core" in modules     # the scan sees the imports
    assert not {m.split(".")[0] for m in modules} & {"logging", "sys", "warnings", "traceback", "os", "io"}
    calls = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert "len" in calls and not calls & {"print", "open", "breakpoint"}
