"""What the page's reader of version-3 key wraps and its key fingerprints must answer, in Node and in every engine.

tests/js/hybrid_wrap_v3.js runs the reader over the frozen vectors of tests/fixtures/crypto/hybrid-wrap-v3 and over
forms they do not hold; answers() gives its whole output, taken from the vectors and not from the page's code.
"""
import json
from pathlib import Path

CRYPTO = Path(__file__).resolve().parent / "fixtures" / "crypto"
WRAPS, REFUSALS = "hybrid-wrap-v3/hybrid-wrap-v3.json", "hybrid-wrap-v3/hybrid-wrap-v3-refusals.json"
FINGERPRINTS = "fingerprint-sha384-v1/fingerprint-sha384-v1.json"


def read(name: str) -> dict:
    return json.loads((CRYPTO / name).read_text(encoding="utf-8"))


def _joined(value) -> str:
    return "".join(value) if isinstance(value, list) else value


def _opened(vectors: dict, case: dict) -> dict:
    if case["kind"] == "linktoken":
        return {"token": _joined(case["plaintext"])}
    if case["kind"] != "teampriv":
        return {"key": _joined(case["plaintext"]), "algorithm": "AES-GCM", "usages": ["decrypt", "encrypt"]}
    team = next(k for k in vectors["keys"] if k["name"] == case["team_key"])
    return {
        "fields": ["classicalPrivateKey", "hybridPrivateKey"], "hybrid": _joined(team["public_key"]),
        # The team's classical key can agree, and nothing else; the page cannot read it back.
        "classical": {"extractable": False, "usages": ["deriveBits"], "algorithm": "ECDH"}, "agrees": True,
    }


# A wrap whose text or whose row is not what a writer stores, and a caller that asks for something there is not.
FORMS = {
    "the vector itself": "accepted",
    "nothing": "WRAP_INVALID @ openWrapV3.version",
    "an empty wrap": "WRAP_INVALID @ openWrapV3.version",
    "not base64 after its header": "WRAP_INVALID @ openWrapV3.header-and-length",
    "a line break after it": "WRAP_INVALID @ openWrapV3.header-and-length",
    "a line break in it": "WRAP_INVALID @ openWrapV3.header-and-length",
    "base64url": "WRAP_INVALID @ openWrapV3.header-and-length",
    "a row with no suite": "WRAP_INVALID @ openWrapV3.suite",
    "a row with a number for a suite": "WRAP_INVALID @ openWrapV3.suite",
    "a row with a suite in capitals": "WRAP_INVALID @ openWrapV3.suite",
    "a key that is no hybrid key": "KEY_UNUSABLE @ openWrapV3.own-key",
    "three megabytes": "WRAP_INVALID @ openWrapV3.header-and-length",
    "decoded_of_it": 12,                                    # characters: the header's, and no more
    "the kind wrap-direct": "INVALID_INPUT @ openWrapV3.kind",
    "the kind toString": "INVALID_INPUT @ openWrapV3.kind",
    "the kind undefined": "INVALID_INPUT @ openWrapV3.kind",
    "no options": "KEY_UNUSABLE @ openWrapV3.own-key",
}
KEYS = {
    "public_key": True,
    "shows": [[], "{}"],                                    # a handle that is printed or stored carries no secret
    "not stored yet": "accepted",
    "another stored key": "KEY_MISMATCH @ hybridKeyFromSeed.publicKey",
    "a stored key left out": "INVALID_INPUT @ hybridKeyFromSeed.input",
    "a short seed": "KEY_MISMATCH @ hybridKeyFromSeed.seed",
    "a seed as text": "INVALID_INPUT @ hybridKeyFromSeed.input",
    "one key twice": "accepted",
    "gives the first": True,
    "two keys": "WRAP_FAILED @ sameVaultKey.differ",
    "no second key": "WRAP_FAILED @ sameVaultKey",
    "a forgotten key": "KEY_UNUSABLE @ hybridPublicKey",
}
# The page cannot read here: never a damaged wrap, and never a key that belongs to somebody else.
WITHOUT = {
    "a library that does not arrive": "CRYPTO_UNAVAILABLE @ provider.load",
    "a library that answers wrongly": "CRYPTO_UNAVAILABLE @ provider.selfTest",
    "no platform crypto": "CRYPTO_UNAVAILABLE @ subtle",
}
NO_LIBRARY = "CRYPTO_UNAVAILABLE @ provider.load"


def _fingerprints() -> dict:
    vectors = read(FINGERPRINTS)
    out = {c["name"]: c["column"] for c in vectors["components"]}
    for person in vectors["persons"]:
        shown = {"fingerprint": person["column"], "shown": person["shown"]}
        out[f"person: {person['name']}"] = out[f"person, the other way round: {person['name']}"] = shown
    out.update({r["name"]: f"KEY_UNUSABLE @ {r['kind']}Fingerprint" for r in vectors["refusals"]})
    return out


def answers() -> dict:
    vectors, refusals = read(WRAPS), read(REFUSALS)
    return {
        "opened": {c["name"]: _opened(vectors, c) for c in vectors["cases"]},
        "refused": {r["name"]: f"{r['answer']} @ openWrapV3.{r['step']}" for r in refusals["cases"]},
        "forms": FORMS, "keys": KEYS, "fingerprints": _fingerprints(), "without": WITHOUT,
        "no_library": NO_LIBRARY,
    }
