"""The functions a call computes with (``static/js/call_primitives.js``), run on Node over the page's own providers.

``static/js/call_keys.js`` says at its top what it takes from them. ``tests/js/call_primitives_check.js`` asks each of
those promises of the page's own files; the keys of whole calls run on the same functions in ``tests/test_call_keys.py``,
against a second implementation on the server's library, and in real browsers in ``tests/test_ui_calls_encrypted.py``.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _js_source import strip_comments
from app.core import crypto_suites

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / "static" / "js"
FUNCTIONS = JS / "call_primitives.js"
READ_ONLY = "CRYPTO_UNAVAILABLE @provider.readOnly"
NOT_LOADED = "CRYPTO_NOT_LOADED @provider.load"
FAILED_CHECK = "CRYPTO_UNAVAILABLE @provider.selfTest"


@pytest.fixture(scope="module")
def seen() -> dict:
    node = shutil.which("node")
    assert node, "these tests need Node"
    ran = subprocess.run([node, str(ROOT / "tests" / "js" / "call_primitives_check.js")], capture_output=True,
                         text=True, encoding="utf-8", timeout=240)
    assert ran.returncode == 0, ran.stderr
    return json.loads(ran.stdout)


def _code(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8"))


def test_the_page_has_every_function_the_keys_of_a_call_ask_for_and_no_other(seen):
    header = (JS / "call_keys.js").read_text(encoding="utf-8").split("*/")[0]
    described = re.findall(r"^ \*     (\w+)\(", header, flags=re.M)
    assert seen["shape"]["names"] == sorted(described) and len(set(described)) == 10


def test_no_later_script_puts_others_in_their_place(seen):
    shape = seen["shape"]
    assert shape["frozen"] is True and shape["writable"] is False and shape["configurable"] is False
    assert shape["another"] == shape["again"] == shape["one"] == "TypeError"


def test_they_give_the_published_answers(seen):
    got = seen["published"]
    assert got["hkdf"] and got["sealed"] and got["opened"]
    assert got["sha384"] == hashlib.sha384(b"abc").hexdigest()
    assert got["lengths"] == [1, 12, 32, 48] and got["different"]


def test_each_opens_what_the_other_sealed(seen):
    """Two pages, and the functions the tests wrote for themselves with another library."""
    assert len(seen["between"]) == 9
    assert all(got == [1713, True] for got in seen["between"].values()), seen["between"]


def test_a_public_key_that_is_not_one_is_refused(seen):
    keys = dict(seen["refused"]["keys"])
    assert keys.pop("good") == "done"
    assert set(keys.values()) == {"TypeError"}, keys


def test_what_was_changed_does_not_open(seen):
    opens = dict(seen["refused"]["opens"])
    assert opens.pop("good") == "done"
    assert len(opens) == 10 and "done" not in opens.values(), opens


def test_a_private_key_shows_nothing_and_opens_in_its_own_page_only_until_it_is_forgotten(seen):
    assert seen["handle"] == {"type": "object", "own": 0, "json": "{}", "cloned": [], "frozen": True,
                              "publicKey": 1665}
    refused = seen["refused"]
    assert refused["elsewhere"] == refused["forgotten"] == "KEY_UNUSABLE @openHalf.own-key"
    assert refused["underWay"] == "done", "what was begun before the call ended ends well"
    assert refused["twice"] == "TypeError"


def test_what_is_given_is_copied_before_anything_is_waited_for(seen):
    """A provider reads its input after its own check, so after a wait, and the keys' module overwrites a secret as
    soon as it has handed it over."""
    assert seen["copies"] == dict.fromkeys(
        ("sha384", "hkdfSha384", "aesGcmSeal", "aesGcmOpen", "sealTo", "openFrom", "leaves"), True)


def test_only_bytes_are_taken(seen):
    """An ArrayBuffer has no length of its own and would be read as nothing, {length: 32} as a key of zeros."""
    assert seen["kinds"] == {"asked": 135, "taken": []}


def test_an_answer_is_the_callers_own_and_stays_nowhere_else(seen):
    assert seen["answers"] == {"apart": True, "again": True, "whole": True}


def test_a_half_that_nobody_could_open_is_not_sent(seen):
    """The library is checked once; a text of another length that it makes later is looked at before it goes out."""
    assert seen["late"] == {"right": "done", "short": "TypeError", "long": "TypeError", "none": "TypeError"}


def test_no_copy_of_a_secret_is_left_behind(seen):
    assert seen["wiped"]["copies"] >= 4, "the platform saw the copies"
    assert seen["wiped"]["left"] == 0
    assert seen["wiped"]["given"] == 0, "the platform got a copy, never the caller's own bytes"
    # A key and a nonce are derived from the secret of each seal: once to seal, once to open.
    assert (seen["wiped"]["shared"], seen["wiped"]["sharedLeft"]) == (4, 0)


def test_the_library_is_fetched_once_with_the_first_call_and_again_after_a_failure(seen):
    got = seen["loading"]
    assert (got["before"], got["hash"], got["after"], got["again"]) == (0, 0, 1, 1)
    assert got["failed"] == [NOT_LOADED, NOT_LOADED]
    assert got["later"] == got["works"] == "done"
    assert got["none"] == NOT_LOADED


def test_a_provider_that_computes_wrongly_ends_every_call_of_this_page(seen):
    assert len(seen["lies"]) == 8
    for what, said in seen["lies"].items():
        assert said == [FAILED_CHECK, FAILED_CHECK], what


def test_a_suite_taken_out_of_use_ends_every_call(seen):
    """Of the page's own registry. What an administrator's list allows is asked by the vault (app/core/calls.py)."""
    names = {suite.name for suite in crypto_suites.REGISTRY.suites
             if suite.kind in ("call-half", "call-secret", "call-check")}
    assert set(seen["registry"]["names"]) == names and len(names) == 3
    got = seen["registry"]["got"]
    assert len(got) == 8 and set(got.values()) == {READ_ONLY}, got


def test_with_a_file_missing_the_page_has_no_functions_or_says_so(seen):
    assert seen["parts"] == {"none": "object", "app": "undefined", "module": "undefined",
                             "providers": "CRYPTO_UNAVAILABLE @provider.module"}


def test_the_file_computes_nothing_itself():
    """One key schedule of HPKE in the page, one opening, one random source: those of the crypto module."""
    code = _code(FUNCTIONS)
    for word in ("subtle.", "getRandomValues", "Math.random", "HPKE", "HMAC", "SHA-", "AES-", "fetch", "localStorage",
                 "console", "eval"):
        assert word not in code, word
    assert "_hpkeSchedule('call.half'" in code and "_v3Open('call.half'" in code and "_randomBytes(" in code
    # The worker derives the keys of frames, which is another construction (RFC 9605): it has no HPKE either.
    schedules = [path.name for path in JS.glob("*.js") if "'base_nonce'" in _code(path)]
    assert schedules == ["ecc_crypto.js"]


def test_the_uses_are_those_the_providers_name():
    code = _code(FUNCTIONS)
    named = set(re.findall(r"'(call\.[a-z]+)'", code))
    assert named == set(re.findall(r"'(call\.[a-z]+)':", _code(JS / "crypto_providers.js")))
    assert named == {"call.half", "call.secret", "call.check"}


def test_every_call_of_a_provider_is_of_a_kind_that_was_checked_before_the_call():
    """ready() has each of them check itself: a family that a function asks for and ready() does not know would fail in
    the middle of a call."""
    code = _code(FUNCTIONS)
    steps = dict(re.findall(r"'(call\.[a-z]+)': Object\.freeze\(\[([^\]]*)\]\)", code))
    checked = {(use, family) for use, families in steps.items() for family in re.findall(r"'(\w+)'", families)}
    asked = {(use, family) for family, use in re.findall(r"\.(hybridKem|kdf|mac|aead|hash)\('(call\.[a-z]+)'\)", code)}
    # HPKE's key schedule and its opening, in the crypto module, ask under the use they are given.
    module = _code(JS / "ecc_crypto.js")
    for name in ("_hpkeSchedule", "_v3Open"):
        (body,) = re.findall(rf"^    async {name}\(use, .*?^    \}}$", module, flags=re.M | re.S)
        asked |= {("call.half", family) for family in re.findall(r"\.(hybridKem|kdf|mac|aead|hash)\(use\)", body)}
    assert asked == checked
