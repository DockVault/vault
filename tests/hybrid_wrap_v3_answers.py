"""What the page's reader and writer of version-3 key wraps and its key fingerprints must answer, in Node and in every
engine.

tests/js/hybrid_wrap_v3.js runs them over the frozen vectors of tests/fixtures/crypto/hybrid-wrap-v3 and over forms
they do not hold; answers() gives its whole output but the wraps it wrote, taken from the vectors and not from the
page's code. Those wraps are new each time: not_opened_by_the_reference() has another implementation read them.
"""
import base64
import dataclasses
import json
from pathlib import Path

CRYPTO = Path(__file__).resolve().parent / "fixtures" / "crypto"
WRAPS, REFUSALS = "hybrid-wrap-v3/hybrid-wrap-v3.json", "hybrid-wrap-v3/hybrid-wrap-v3-refusals.json"
FINGERPRINTS = "fingerprint-sha384-v1/fingerprint-sha384-v1.json"
REGISTRATION = "pq-registration-v1/pq-registration-v1.json"
REGISTRATION_REFUSALS = "pq-registration-v1/pq-registration-v1-refusals.json"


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
    "a bit set that no byte holds": "WRAP_INVALID @ openWrapV3.header-and-length",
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
    "its own suite only reserved": "CRYPTO_UNAVAILABLE @ openWrapV3.suite",
    "a row with a suite that is only reserved": "WRAP_UNSUPPORTED @ openWrapV3.suite",
    "a team that is another vault's": "WRAP_INVALID @ openWrapV3.context",
    # The caller's own list of the team's keys: bytes that are no keys say nothing about the wrap.
    "no classical team key": "WRAP_INVALID @ openWrapV3.context",
    "a compressed classical team key": "WRAP_INVALID @ openWrapV3.context",
    "a hybrid team key a byte short": "WRAP_INVALID @ openWrapV3.context",
    "another classical team key": "WRAP_FAILED @ openWrapV3.plaintext",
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
    "a vault without a check": "accepted",
    "two keys": "WRAP_FAILED @ sameVaultKey.differ",
    "two keys, and no check": "WRAP_FAILED @ sameVaultKey.differ",
    # Whoever wrote both wraps chose one key twice: only the vault's own check of the epoch tells.
    "one key twice, and not the vault's": "WRAP_FAILED @ sameVaultKey.check",
    "the check of another epoch": "WRAP_FAILED @ sameVaultKey.check",
    "the check of another vault": "WRAP_FAILED @ sameVaultKey.check",
    # A caller says that a vault has no check, and never leaves it out.
    "a check left out": "INVALID_INPUT @ sameVaultKey.vault",
    "an empty check": "INVALID_INPUT @ sameVaultKey.vault",
    "no vault": "INVALID_INPUT @ sameVaultKey.vault",
    "no second key": "CRYPTO_OPERATION_FAILED @ sameVaultKey",
    "compared, and overwritten": [True, 0],                 # secrets were seen, and none of them is left
    "different, and overwritten": [True, 0],
    "a public key written into": True,
    "a forgotten key": "KEY_UNUSABLE @ hybridPublicKey",
    "seeds left by a key in use": [True, 1],
    "seeds left by a forgotten key": [True, 0],
    "seeds left by a refused key": [True, 0],
    "seeds left by a refused list": [True, 0],
    "seeds left by a shared list": [True, 0],
}
# The page cannot read here: never a damaged wrap, and never a key that belongs to somebody else.
WITHOUT = {
    "a library that does not arrive": "CRYPTO_NOT_LOADED @ provider.load",
    "a library that answers wrongly": "CRYPTO_UNAVAILABLE @ provider.selfTest",
    "no BigInt": "CRYPTO_UNAVAILABLE @ bigint",
    "no platform crypto": "CRYPTO_UNAVAILABLE @ subtle",
}
NO_LIBRARY = "CRYPTO_NOT_LOADED @ provider.load"


# What the writer answers. It made no wrap, so it never says that a wrap is damaged; sharing a team's keys opens
# one's own wrap first, and that wrap may be.
_CONTEXT = ("subjectType note-link", "subjectType undefined", "subjectType toString", "subjectId x", "subjectId null",
            "recipientType team", "recipientType room", "recipientId ", "recipientId 7", "recipientKeySuite 0x0101",
            "recipientKeySuite undefined", "recipientGeneration 0", "recipientGeneration 1.5",
            "recipientGeneration 1", "recipientGeneration 2147483648", "epoch 0", "epoch -1", "epoch 2147483648",
            "epoch undefined", "no context")
NOT_WRITTEN = {
    "nothing wrong": "accepted",
    "no recipient": "KEY_UNUSABLE @ sealWrapV3.recipient-key",
    "a recipient a byte short": "KEY_UNUSABLE @ sealWrapV3.recipient-key",
    "a number of the recipient at the modulus": "KEY_UNUSABLE @ sealWrapV3.recipient-key",
    "a recipient off the curve": "KEY_UNUSABLE @ sealWrapV3.recipient-key",
    **{name: "INVALID_INPUT @ sealWrapV3.context" for name in _CONTEXT},
    "a key of 16 bytes": "INVALID_INPUT @ sealWrapV3.payload",
    "a key that cannot be read out": "INVALID_INPUT @ sealWrapV3.payload",
    "no key": "INVALID_INPUT @ sealWrapV3.payload",
    "a kind there is not": "INVALID_INPUT @ sealWrapV3.kind",
    "a token: empty": "INVALID_INPUT @ sealWrapV3.payload",
    "a token: no text": "INVALID_INPUT @ sealWrapV3.payload",
    "a token: half of a pair": "INVALID_INPUT @ sealWrapV3.payload",
    "a token: a byte-order mark first": "INVALID_INPUT @ sealWrapV3.payload",
    "a token: the longest": "accepted",
    "a token: one longer": "INVALID_INPUT @ sealWrapV3.length",
    "a team's keys: right": "accepted",
    "a team's keys: no public keys": "INVALID_INPUT @ sealWrapV3.teamKeys",
    "a team's keys: another classical key listed": "KEY_MISMATCH @ sealWrapV3.teamKeys",
    "a team's keys: another hybrid key listed": "KEY_MISMATCH @ sealWrapV3.teamKeys",
    "a team's keys: no classical key": "KEY_UNUSABLE @ sealWrapV3.payload",
    "a team's keys: no hybrid key": "KEY_UNUSABLE @ sealWrapV3.payload",
    "a team's keys: a classical key that cannot be read out": "KEY_UNUSABLE @ sealWrapV3.payload",
    "one's own: right": "accepted",
    "one's own: another stored key": "KEY_MISMATCH @ sealAndOpenWrapV3.own-key",
    "one's own: a key forgotten before it is read back": "KEY_UNUSABLE @ sealAndOpenWrapV3.own-key",
    "a platform that gives a point off the curve": "CRYPTO_OPERATION_FAILED @ sealWrapV3",
    "one's own: no key": "KEY_UNUSABLE @ sealAndOpenWrapV3.own-key",
    "shared: right": "accepted",
    "shared: nobody": "KEY_UNUSABLE @ shareTeamKeysV3.recipient-key",
    "shared: no generation": "INVALID_INPUT @ shareTeamKeysV3.context",
    "shared: another person's wrap": "WRAP_FAILED @ shareTeamKeysV3.open",
    "shared: a wrap with a changed byte": "WRAP_FAILED @ shareTeamKeysV3.open",
    "shared: another team": "WRAP_FAILED @ shareTeamKeysV3.plaintext",
    "a library that seals rightly": "accepted",
    "a library that seals wrongly": "CRYPTO_OPERATION_FAILED @ sealAndOpenWrapV3.read-back",
    "a wrap that holds another key": "CRYPTO_OPERATION_FAILED @ sealAndOpenWrapV3.read-back",
    "a platform gone before the key is used": "CRYPTO_UNAVAILABLE @ platform",
}


def _written(vectors: dict) -> dict:
    names = [c["name"] for c in vectors["cases"]]
    teams = [c["name"] for c in vectors["cases"] if c["kind"] == "teampriv"]
    nothing_left = [True, 0]                                # secrets were seen, and none of them is left
    return {
        "seals": {c["name"]: {"suite": [c["suite"]] * 2, "read": [True, True], "new_each_time": True}
                  for c in vectors["cases"]},
        "refused": NOT_WRITTEN,
        # A list of the two known keys, whatever else the wrap it came from held.
        "shared": {name: {"length": 1926, "extractable": False, "hybrid": True, "agrees": True} for name in teams},
        "erased": {"the list that was shared": nothing_left,
                   **{f"{how}: {name}": nothing_left for how in ("opened", "sealed", "sealed and opened")
                      for name in names},
                   **{f"shared: {name}": nothing_left for name in teams}},
        "seed": [32, True, "accepted", 1665, "KEY_UNUSABLE @ checkHybridPublicKey.recipient-key"],
    }


STEPS_THAT_FAIL = [f"CRYPTO_OPERATION_FAILED @ openWrapV3.{step}"
                   for step in ("context", "decapsulate", "key-schedule", "plaintext")]
# What a caller does with its own buffers, objects and keys while a call runs changes nothing in it; and a step that
# fails leaves no secret behind.
MEANWHILE = {
    "a seed overwritten after the call": True,
    "one context for two people": ["accepted", "accepted"],
    "a recipient's key changed after the call": "accepted",
    "a team's list, its generation and its keys changed after the call": "accepted",
    "a team's list shared, everything changed after the call": "accepted",
    # The first value: there were more than ten calls to try. A forgotten key is one's own key that is gone, and a call
    # that fails is the platform's trouble in the step it names: neither is a word about the wrap. The seal's own
    # refusal is one, and has one name.
    "a key forgotten while a wrap is opened": [True, "KEY_UNUSABLE @ openWrapV3.own-key", "accepted"],
    "a call that fails while a wrap is opened": [True, *STEPS_THAT_FAIL, "WRAP_FAILED @ openWrapV3.open"],
    "a call that fails in another way": [
        True, *sorted([*STEPS_THAT_FAIL, "CRYPTO_OPERATION_FAILED @ openWrapV3.open"])],
    "a call that fails while a team's list is opened": [True, *STEPS_THAT_FAIL, "WRAP_FAILED @ openWrapV3.open"],
    "a team's list on a platform that takes any signature": "CRYPTO_OPERATION_FAILED @ openWrapV3.plaintext",
    "a key of another algorithm": "INVALID_INPUT @ sealWrapV3.payload",
    "a recipient as a plain list": "KEY_UNUSABLE @ sealWrapV3.recipient-key",
    "a suite as a list": "WRAP_INVALID @ openWrapV3.suite",
    "left by a failed step": {name: [f"CRYPTO_OPERATION_FAILED @ {step}", True, 0] for name, step in (
        ("a seed's P-384 half", "hybridKeyFromSeed"), ("an opening's agreement", "openWrapV3.decapsulate"),
        ("an opening's ML-KEM", "openWrapV3.decapsulate"), ("a seal's ML-KEM", "sealWrapV3"))},
}


def not_opened_by_the_reference(sealed: dict) -> dict:
    """Which of the wraps the page wrote the Python reference does not open to what was sealed, by pyca's HPKE and by
    its own second one: {} when all is well. `sealed` is the harness's member of that name."""
    import hybrid_wrap_v3_reference as ref

    vectors = read(WRAPS)
    keys = {k["name"]: k for k in vectors["keys"]}
    points = {k["name"]: bytes.fromhex(_joined(k["public_key"])) for k in vectors["keys"] + vectors["classical_keys"]}
    out = {}
    names = [c["name"] for c in vectors["cases"]]
    want = {*names, *(f"shared: {c['name']}" for c in vectors["cases"] if c["kind"] == "teampriv")}
    if set(sealed) != want:
        return {"the wraps themselves": sorted(set(sealed) ^ want)}
    for name, wraps in sealed.items():
        case = next(c for c in vectors["cases"] if c["name"] == name.removeprefix("shared: "))
        reader = keys[case["recipient_key"]]
        context = ref.Context(**{**case["context"], "recipient_key_suite": 0x0102})
        if name.startswith("shared: "):
            reader = keys["other member"]
            context = dataclasses.replace(context, recipient_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                                          recipient_generation=4)
        key = ref.HybridKey(*(bytes.fromhex(_joined(reader[half])) for half in ("mlkem1024_seed", "p384_scalar")))
        plaintext = bytes.fromhex(_joined(case["plaintext"]))
        if case["kind"] == "teampriv":                      # the page writes the two keys it knows, and no other
            plaintext = plaintext[:2 * 10 + 185 + 32]
        for at, wrap in enumerate(wraps):
            for second in (False, True):
                try:
                    got = ref.open_wrap(case["kind"], int(case["suite"], 16), base64.b64decode(wrap), context, key,
                                        stored_public_key=points[reader["name"]],
                                        classical_public_key=points.get(case.get("classical_key")),
                                        team_public_key=points.get(case.get("team_key")), second=second)
                except ref.Refused as error:
                    got = error
                if got != plaintext:
                    out[f"{name}, {at}, {second}"] = str(got)
    return out


def _fingerprints() -> dict:
    vectors = read(FINGERPRINTS)
    out = {c["name"]: c["column"] for c in vectors["components"]}
    for person in vectors["persons"]:
        shown = {"fingerprint": person["column"], "shown": person["shown"]}
        out[f"person: {person['name']}"] = out[f"person, the other way round: {person['name']}"] = shown
    out.update({r["name"]: f"KEY_UNUSABLE @ {r['kind']}Fingerprint" for r in vectors["refusals"]})
    # Bytes of the right length that are no key get no fingerprint: two people would compare one that means nothing.
    spoilt = [f"{key}, {how}" for key in ("a P-384 key", "a hybrid key")
              for how in ("its first byte another", "its point off the curve", "every byte zero")]
    out.update({name: "KEY_UNUSABLE @ componentFingerprint"
                for name in (*spoilt, "a hybrid key, a number of it at the modulus")})
    return out


def answers() -> dict:
    vectors, refusals = read(WRAPS), read(REFUSALS)
    return {
        "opened": {c["name"]: _opened(vectors, c) for c in vectors["cases"]},
        "refused": {r["name"]: f"{r['answer']} @ openWrapV3.{r['step']}" for r in refusals["cases"]},
        "forms": FORMS, "keys": KEYS, "fingerprints": _fingerprints(), "without": WITHOUT,
        "written": _written(vectors), "meanwhile": MEANWHILE,
        "no_library": NO_LIBRARY,
    }


def possession() -> dict:
    """The page's answer to a challenge sealed to a key just registered, and what it says to one that is not for it.
    Another person, key, number, challenge or expiry is another info, so the seal does not open."""
    at = "answerPossession"
    pop = next(c for c in read(REGISTRATION)["cases"] if c["kind"] == "pop")
    closed = [r["name"] for r in read(REGISTRATION_REFUSALS)["cases"] if r["kind"] == "pop-open"]
    said = {
        f"WRAP_FAILED @ {at}.open": ["another person", "another component", "another challenge", "another generation",
                                     "another expiry"],
        f"INVALID_INPUT @ {at}.context": ["an expiry as text", "an expiry below zero",
                                          "an expiry that is no whole number", "a generation of zero",
                                          "a generation as text", "no person", "an id that is none"],
        f"KEY_UNUSABLE @ {at}.own-key": ["no key"],
        f"WRAP_INVALID @ {at}.length": ["no challenge", "a challenge a byte short", "a challenge two bytes short",
                                        "a challenge with three bytes behind it"],
        f"WRAP_INVALID @ {at}.kem-output": ["a one-time point off the curve"],
    }
    return {"answer": _joined(pop["answer"]), "refused": {name: f"WRAP_FAILED @ {at}.open" for name in closed},
            "changed": {name: answer for answer, names in said.items() for name in names},
            "secrets_seen": True, "secrets_left": 0}
