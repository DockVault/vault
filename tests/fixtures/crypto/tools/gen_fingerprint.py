"""Make the fingerprint-sha384-v1 vectors with the test-only reference ``tests/hybrid_wrap_v3_reference.py``.

From the repository root:

    python tests/fixtures/crypto/tools/gen_fingerprint.py [--out DIR]

``docs/design/vault-zk-hybrid-wrap-v3.md`` (section 3.4) defines the fingerprint ``dv-fingerprint-sha384``
(``0x0723``): a component's, over its key type and its public key, and a person's, over every active component's
fingerprint in ascending order of key type, under a label of its own. This makes the vector file of
``tests/fixtures/crypto/fingerprint-sha384-v1/`` and its manifest from the committed keys of
``pq-registration-v1/``: the three hybrid keys made from named seeds, and the P-384 identity key of the person of
its proof of possession. Every byte follows from those keys, so a second run gives the same bytes.

Regenerate only for a change that is meant to change the vectors, and change the document first.
"""

from __future__ import annotations

import hashlib

import fixture_io as io
import hybrid_wrap_v3_reference as v3

FIXTURE = "fingerprint-sha384-v1"
VECTORS = "fingerprint-sha384-v1.json"

SCHEMA = "dockvault-crypto-vector-v1"
NOTICE = "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT"
FORMAT = "key fingerprint sha384 v1"
SPEC = ["docs/design/vault-zk-hybrid-wrap-v3.md"]
SOURCES = ["tests/hybrid_wrap_v3_reference.py"]
KEYS_FROM = "pq-registration-v1/pq-registration-v1.json"

PERSON = "pq person"
IDENTITY = "the identity key of pq person"

DESCRIPTION = [
    "The fingerprint dv-fingerprint-sha384 (0x0723). A component's is SHA-384 over",
    "0x15 || \"dv-fingerprint-sha384\" || key_suite_id (2, big-endian) || length of the public key",
    "(4, big-endian) || public key; the column holds it as 96 lowercase hex digits. A person's is",
    "SHA-384 over 0x1c || \"dv-fingerprint-sha384-person\" || count (1) || each component fingerprint",
    "in ascending order of key_suite_id, over the classical key and the hybrid key together; its own",
    "label keeps a person's input from ever beginning as a component's. People compare the first 20",
    "bytes, shown as 40 lowercase hex digits in groups of four with one space between. The keys are",
    "those of pq-registration-v1: three hybrid keys from named seeds (1,665 bytes each) and the",
    "P-384 identity key of the person of its proof of possession (a 97-byte uncompressed point).",
    "input_head is what the hash reads before the public key. A refusal names a key or a set of",
    "components that has no fingerprint.",
]


def _keys() -> dict:
    """The components, by name: (key type, public key), from the committed pq-registration-v1 vectors."""
    doc = io.load(io.CRYPTO / KEYS_FROM)
    out = {k["name"]: (v3.KEY_SUITE_HYBRID, io.hexjoin(k["public_key"])) for k in doc["keys"]
           if k["name"] in ("pq person", "pq other", "pq team")}
    (proof,) = [c for c in doc["cases"] if c["name"] == "the identity proof of operation 0x07"]
    out[IDENTITY] = (v3.KEY_SUITE_P384, io.hexjoin(proof["identity_public_point"]))
    return out


def component_entry(name: str, suite: int, key: bytes) -> dict:
    data = v3.component_fingerprint_input(suite, key)
    fingerprint = v3.component_fingerprint(suite, key)
    assert hashlib.sha384(data).digest() == fingerprint and data.endswith(key)
    source = (f"{KEYS_FROM}, the identity_public_point of the key-proof case"
              if suite == v3.KEY_SUITE_P384 else f"{KEYS_FROM}, key \"{name}\"")
    return {"name": name, "key_suite_id": f"0x{suite:04x}", "from": source, "public_key_length": len(key),
            "public_key": io.hexval(key), "input_head": io.hexval(data[:-len(key)]),
            "fingerprint": io.hexval(fingerprint), "column": fingerprint.hex()}


def person_entry(name: str, names: list, keys: dict) -> dict:
    components = [keys[n] for n in names]
    data = v3.person_fingerprint_input(components)
    fingerprint = v3.person_fingerprint(components)
    assert hashlib.sha384(data).digest() == fingerprint
    return {"name": name, "components": list(names), "count": len(names), "input": io.hexval(data),
            "fingerprint": io.hexval(fingerprint), "column": fingerprint.hex(),
            "shown": v3.shown_fingerprint(fingerprint)}


def refusal(name: str, kind: str, **values) -> dict:
    return {"name": name, "kind": kind, **values, "answer": "refused"}


def refusals(keys: dict) -> list:
    point = keys[IDENTITY][1]
    compressed = bytes([2 + (point[-1] & 1)]) + point[1:49]
    out = [
        refusal("a hybrid key one byte short", "component", key_suite_id="0x0102", key=PERSON, drop_last=1),
        refusal("a P-384 point in compressed form", "component", key_suite_id="0x0101",
                public_key=io.hexval(compressed)),
        refusal("the P-384 point given as the hybrid key type", "component", key_suite_id="0x0102", key=IDENTITY),
        refusal("a key type with no fingerprint here", "component", key_suite_id="0x01f0", key=PERSON),
        refusal("a person with two hybrid components", "person", components=[IDENTITY, PERSON, "pq other"]),
        refusal("a person with the hybrid key alone", "person", components=[PERSON]),
        refusal("a person with the classical key alone", "person", components=[IDENTITY]),
        refusal("a person with no component", "person", components=[]),
    ]
    for entry in out:
        try:
            if entry["kind"] == "component":
                suite = int(entry["key_suite_id"], 16)
                key = io.hexjoin(entry["public_key"]) if "public_key" in entry else keys[entry["key"]][1]
                v3.component_fingerprint(suite, key[:len(key) - entry.get("drop_last", 0)])
            else:
                v3.person_fingerprint([keys[n] for n in entry["components"]])
        except ValueError:
            continue
        raise AssertionError(entry["name"])
    return out


def documents() -> dict:
    keys = _keys()
    order = [PERSON, "pq other", "pq team", IDENTITY]
    return {VECTORS: {
        "schema": SCHEMA, "test_only": True, "notice": NOTICE, "format": FORMAT, "spec": list(SPEC),
        "fixture_id": FIXTURE, "source_paths": list(SOURCES), "description": list(DESCRIPTION),
        "suite": f"0x{v3.FINGERPRINT_SUITE:04x}",
        "labels": {"component": v3.COMPONENT_FINGERPRINT_LABEL.decode("ascii"),
                   "person": v3.PERSON_FINGERPRINT_LABEL.decode("ascii")},
        "components": [component_entry(n, *keys[n]) for n in order],
        # The components are listed as a page might hold them, the hybrid key first; the fingerprint sorts them.
        "persons": [person_entry(PERSON, [PERSON, IDENTITY], keys)],
        "refusals": refusals(keys),
    }}


def manifest(target) -> dict:
    return {"schema": "dockvault-crypto-manifest-v1", "test_only": True, "notice": NOTICE, "format": FORMAT,
            "vectors": [{"path": VECTORS, "sha256": hashlib.sha256((target / VECTORS).read_bytes()).hexdigest()}]}


def generate(target):
    docs = documents()
    for name, doc in docs.items():
        io.dump(target / name, doc)
    io.dump(target / "manifest.json", manifest(target))
    doc = docs[VECTORS]
    return len(doc["components"]), len(doc["persons"]), len(doc["refusals"])


if __name__ == "__main__":
    components, persons, refused = generate(io.out_dir(FIXTURE))
    print(components, "components,", persons, "person,", refused, "refusals")
