"""The browser's crypto providers (``static/js/crypto_providers.js``).

``tests/js/crypto_providers.js`` runs the module under Node's WebCrypto and prints what it saw. These
tests hold it to the rules of ``docs/design/vault-crypto-providers.md`` section 12:

* every known answer is the published one, recomputed here without the module;
* each family checks itself against them, with no key generated and no randomness drawn;
* a platform that answers any of them wrongly, or lacks an algorithm, loses that family and only that
  family, for good, and its uses fail closed with CRYPTO_UNAVAILABLE;
* a page without crypto gets the accessor's own error, and nothing is dropped for it;
* each use resolves to its suite's components, through the registry, and a reserved suite resolves to
  nothing;
* the keys that come back are what the caller asked for.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import shutil
import subprocess
from pathlib import Path

import hybrid_wrap_v3_reference as ref
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap

from app.core import crypto_suites
from app.core.crypto_providers.provider_set import READ_ONLY_STATUSES
from app.core.crypto_providers import known_answers as server
import _page_files as pf

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "js" / "crypto_providers.js"
MODULE = ROOT / "static" / "js" / "crypto_providers.js"
CLIENT = ROOT / "static" / "js" / "ecc_crypto.js"
CALLS = ROOT / "static" / "js" / "call_primitives.js"
INDEX = ROOT / "static" / "index.html"
FAMILIES = ("kem", "kem-hybrid", "kdf", "mac", "aead", "key-wrap", "hash")
# Each provider by its place in the set: a family with a second provider has a second place.
PLACES = {
    "kem": "webcrypto-ecdh", "kdf": "webcrypto-kdf", "mac": "webcrypto-hmac", "aead": "webcrypto-aead",
    "key-wrap": "webcrypto-aes-kw", "hash": "webcrypto-sha", "kdf-sha384": "webcrypto-hkdf-sha384",
    "mac-sha384": "webcrypto-hmac-sha384", "hash-sha384": "webcrypto-sha384", "kem-hybrid": "noble-webcrypto-hybrid",
}
BY_WEBCRYPTO = "noble (ML-KEM, SHA-3) with WebCrypto P-384"
HYBRID_WRAPS = ("wrap.direct.v3", "wrap.team.v3", "wrap.teampriv.v3", "wrap.index.v3", "wrap.linktoken.v3",
                "wrap.note.hybrid", "wrap.notelink.hybrid")
REFUSED = "CRYPTO_UNAVAILABLE @ provider.selfTest"

# The algorithms a use runs that its suite does not list, each with its reason in the module.
UNLISTED = {
    "wrap.proofkey": {"hash": "SHA-256"},
    "check.lineage": {"hash": "SHA-256"},
    **{use: {"mac": "HMAC-SHA384", "hash": "SHA-384"} for use in HYBRID_WRAPS},
    "proof.possession": {"hash": "SHA-384"},
    "call.half": {"mac": "HMAC-SHA384"},
    # A note's wrap is bound to the hash of the text its key opens.
    "wrap.note": {"hash": "SHA-384"},
    "wrap.notelink": {"hash": "SHA-384"},
    "wrap.notecopy": {"hash": "SHA-384"},
    # So is every wrap of the calendar's.
    "wrap.event": {"hash": "SHA-384"},
    "wrap.answer": {"hash": "SHA-384"},
    "wrap.book": {"hash": "SHA-384"},
    "wrap.roster": {"hash": "SHA-384"},
}

# A use whose suite the registry still reserves: the code is here, and nothing reaches it until the registry says so.
# The page's own code runs with such a suite in use in tests/js/hybrid_wrap_v3.js.
MAY_BE_RESERVED = {"proof.possession"}


def _reserved(table: dict) -> set:
    return {use for use, entry in table.items()
            if crypto_suites.REGISTRY.by_name(entry["suite"]).status == "reserved"}

# A component that names no algorithm: the one each version-2 private-key envelope names in its passphrase slot.
# No provider claims it, so the use resolves to nothing for that role; the suite named in the envelope is used
# through its own use.
NAMED_ELSEWHERE = "named by "


@pytest.fixture(scope="module")
def seen() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser's providers cannot be skipped into passing"
    completed = subprocess.run([node, str(HARNESS)], capture_output=True, text=True, encoding="utf-8",
                               timeout=300, cwd=ROOT)
    assert completed.returncode == 0, completed.stderr[-4000:]
    return json.loads(completed.stdout)


def _h(value: str) -> bytes:
    return bytes.fromhex(value)


def test_the_known_answers_are_the_published_ones(seen):
    k = seen["known_answers"]

    p384 = k["p384"]
    own = ec.derive_private_key(int(p384["scalar"], 16), ec.SECP384R1())
    point = own.public_key().public_numbers()
    assert _h(p384["point"]) == b"\x04" + point.x.to_bytes(48, "big") + point.y.to_bytes(48, "big")
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), _h(p384["peerPoint"]))
    assert own.exchange(ec.ECDH(), peer) == _h(p384["shared"])

    h = k["hkdfSha256"]
    okm = HKDF(hashes.SHA256(), 42, _h(h["salt"]), _h(h["info"])).derive(_h(h["ikm"]))
    assert okm == _h(h["okm"])

    p = k["pbkdf2Sha256"]
    assert hashlib.pbkdf2_hmac("sha256", p["password"].encode(), p["salt"].encode(), p["iterations"], 64) == _h(
        p["dk"])

    m = k["hmacSha256"]
    assert hmac.new(m["key"].encode(), m["message"].encode(), hashlib.sha256).digest() == _h(m["tag"])

    g = k["aes256Gcm"]
    assert AESGCM(_h(g["key"])).encrypt(_h(g["nonce"]), _h(g["plaintext"]), None) == _h(g["sealed"])

    w = k["aes256KeyWrap"]
    assert aes_key_wrap(_h(w["kek"]), _h(w["keyData"])) == _h(w["wrapped"])
    assert aes_key_unwrap(_h(w["kek"]), _h(w["wrapped"])) == _h(w["keyData"])

    s = k["sha256"]
    assert hashlib.sha256(s["message"].encode()).digest() == _h(s["digest"])

    h = k["hkdfSha384"]
    assert HKDF(hashes.SHA384(), 64, _h(h["salt"]), _h(h["info"])).derive(_h(h["ikm"])) == _h(h["okm"])

    m = k["hmacSha384"]
    assert hmac.new(m["key"].encode(), m["message"].encode(), hashlib.sha384).digest() == _h(m["tag"])

    s = k["sha384"]
    assert hashlib.sha384(s["message"].encode()).digest() == _h(s["digest"])

    # The hybrid key type: the seed's expansion, both halves of the key, the KEM output of the message and the
    # one-time scalar, and the secret, all by the reference and the server's library.
    q = k["mlkem1024P384"]
    assert hashlib.shake_256(_h(q["seed"])).digest(112)[64:] == _h(q["scalar"])
    key = ref.HybridKey.from_seed(_h(q["seed"]))
    assert hashlib.sha384(key.public_key).digest() == _h(q["publicKeySha384"])
    vector = json.loads((ROOT / "tests" / "fixtures" / "crypto" / "kat" /
                         "mlkem1024-p384-cfrg-hybrid-kems.json").read_text(encoding="utf-8"))["cases"][0]
    kem_output = _h("".join(vector["kem_output"]))
    one_time = ec.derive_private_key(int(q["oneTimeScalar"], 16), ec.SECP384R1()).public_key().public_numbers()
    assert kem_output[1568:] == b"\x04" + one_time.x.to_bytes(48, "big") + one_time.y.to_bytes(48, "big")
    assert vector["randomness"] == q["message"] + q["oneTimeScalar"]
    assert hashlib.sha384(kem_output).digest() == _h(q["kemOutputSha384"])
    assert ref.decapsulate(key, kem_output)["shared_secret"] == _h(q["shared"])


def test_the_answers_the_server_also_checks_are_the_same_values(seen):
    """Two copies of one published vector: they must not drift apart."""
    k = seen["known_answers"]
    assert _h(k["p384"]["peerPoint"]) == server.P384_PEER_POINT
    assert _h(k["p384"]["scalar"]) == server.P384_SCALAR
    assert _h(k["p384"]["point"]) == server.P384_POINT
    assert _h(k["p384"]["shared"]) == server.P384_SHARED
    assert _h(k["hkdfSha256"]["ikm"]) == server.HKDF_SHA256_IKM
    assert _h(k["hkdfSha256"]["okm"]) == server.HKDF_SHA256_OKM
    assert k["hmacSha256"]["tag"] == server.HMAC_SHA256_TAG.hex()
    assert _h(k["aes256Gcm"]["sealed"]) == server.AES_256_GCM_SEALED


def test_every_family_passes_on_this_platform(seen):
    assert [(r["name"], r["result"]) for r in seen["report"]] == [(name, "passed") for name in PLACES.values()]
    assert [r["family"] for r in seen["report"]] == [place.replace("-sha384", "") for place in PLACES]
    assert {r["name"]: r["library"] for r in seen["report"]} == {
        name: BY_WEBCRYPTO if place == "kem-hybrid" else "WebCrypto platform" for place, name in PLACES.items()}


def test_the_self_tests_draw_nothing_from_the_page_and_make_one_key_pair(seen):
    """A page that fixes its random source in a test sees the same draws with the providers as without. The one pair
    is the platform's own, for the hybrid key type: what is sealed to somebody else is never opened by its writer."""
    effects = seen["effects"]
    assert effects["generateKey"] == 1
    assert effects["getRandomValues"] == 0
    assert effects["report"] == {f: "passed" for f in PLACES}
    # Every family checked itself, and did so once: a later report asks nothing of the platform.
    assert set(effects["calls"]) >= {"digest", "sign", "deriveBits", "deriveKey", "encrypt", "decrypt", "wrapKey",
                                     "unwrapKey"}
    assert effects["calls_on_a_later_report"] == 0


@pytest.mark.parametrize("lie", [
    "digest gives another hash",
    "HMAC gives another tag",
    "HKDF gives other bits",
    "HKDF gives another key",
    "PBKDF2 gives other bits",
    "PBKDF2 gives another key",
    "ECDH gives another secret",
    "a private key gives another public key",
    "a private key beside another key's point is taken for a third",
    "ECDSA verifies a signature under any key",
    "SPKI carries another key",
    "AES-GCM seals to other bytes",
    "AES-GCM opens a changed tag",
    "AES-GCM opens a changed tag when there is no associated data",
    "AES key wrap wraps to other bytes",
    "AES key wrap opens a changed wrap",
    "HKDF is not there",
    "AES key wrap is not there",
    "AES-GCM binds no associated data",
    "AES-GCM opens under other associated data",
    "PBKDF2 runs one iteration",
    "SHA-384 gives another hash",
    "HMAC-SHA384 gives another tag",
    "HKDF-SHA384 gives other bits",
    "HKDF-SHA384 gives another key",
    "SHAKE256 gives other bytes",
    "SHA3-256 gives another hash",
    "ML-KEM makes another public key",
    "ML-KEM sends another ciphertext",
    "ML-KEM sends another secret",
    "a fresh key pair gives another point than its own",
    "ML-KEM receives another secret",
    "ML-KEM does not look at the ciphertext",
])
def test_a_platform_that_answers_wrongly_loses_that_family_and_only_that_one(seen, lie):
    result = seen["lies"][lie]
    family = result["family"]
    # The hybrid key type agrees by the platform's ECDH, hashes by its SHA-384 and derives a pre-shared key by its
    # HKDF-SHA384, and HKDF has a provider for each hash, so an answer that is wrong in what they share stops each of
    # them.
    also = {"SHA-384 gives another hash": ["kem-hybrid"], "ECDH gives another secret": ["kem-hybrid"],
            "ECDSA verifies a signature under any key": ["kem-hybrid"],
            "HKDF-SHA384 gives other bits": ["kem-hybrid"],
            "HKDF is not there": ["kdf-sha384", "kem-hybrid"]}.get(lie, [])
    assert result["also"] == also
    assert result["families"] == {f: ("failed" if f in (family, *also) else "passed") for f in PLACES}
    # Fails closed, every time, and never falls back to anything: no second provider exists.
    assert result["refused"] == result["refused_again"] == result["ready"] == REFUSED
    assert result["others"] == {f: REFUSED if f in also else "accepted" for f in PLACES if f != family}


def test_every_family_has_a_wrong_answer_its_self_test_catches(seen):
    assert {result["family"] for result in seen["lies"].values()} == set(PLACES)
    assert len(seen["lies"]) == 33


def test_no_point_off_the_curve_reaches_the_platform_in_any_form(seen):
    """One engine takes a point that is not on the curve and agrees a key with it, so the provider checks every point
    itself. The engine here takes any point: the family still passes, and it is never asked to import a bad one.

    (mutation: drop checkPoint from publicFromRaw, or checkSpki from publicFromSpki;
    drop the bound on x or on y, the equation, the length, the first byte or the SPKI head's comparison -> red.)
    """
    p = seen["points"]
    assert p["families"] == {f: "passed" for f in PLACES}
    assert (len(p["raw"]), len(p["spki"])) == (12, 14)
    for form in ("raw", "spki"):
        for name, seen_here in p[form].items():
            assert seen_here["answer"].startswith("uncoded TypeError"), (form, name, seen_here)
            assert seen_here["imports"] == 0, (form, name)
    assert set(p["good"]) == {"raw", "raw_as_a_buffer", "raw_inside_a_buffer", "raw_with_x_of_zero",
                              "raw_with_y_of_one", "spki"}
    assert all(g == {"answer": "accepted", "imports": 1} for g in p["good"].values()), p["good"]
    assert p["head"] is True


def test_the_public_half_of_a_private_key_is_the_point_of_its_scalar(seen):
    """Some engines take a private key whose point is another key's, and hand that point back. A key made so would
    pass every comparison with the public key it claims, and open and sign as another.

    (mutation: read the point out of the platform's own encoding of the key; keep the bytes the platform wrote, or the
    scalar; drop the scalar's range -> red.)
    """
    p = seen["points"]
    half = {name: case["answer"] for name, case in p["half"].items()}
    assert half.pop("a scalar that is too large") == "uncoded TypeError: not a P-384 private key"
    assert set(half) == {"its own point", "another key's point", "a point off the curve", "no point"}
    assert set(half.values()) == {"accepted"}, half
    assert p["exports"] == ["pkcs8"] and p["wiped"] is True
    assert p["scalars"] == [True, 0]                        # copies of the scalar were seen, and none is left


def test_any_refusal_of_a_changed_ciphertext_passes_the_aead_self_test_and_an_opening_fails_it(seen):
    # A failed tag is OperationError on every supported engine, but the self-test does not depend on the name: an
    # engine that refused with another error would otherwise lock every zero-knowledge vault. The known answers
    # prove the engine right.
    assert set(seen["refusals"]) == {"AES-GCM refuses a changed ciphertext with a plain Error",
                                     "AES-GCM refuses a changed ciphertext with a TypeError",
                                     "AES-GCM refuses a changed ciphertext with a value that is not an Error"}
    for name, result in seen["refusals"].items():
        assert result == {"families": {f: "passed" for f in PLACES}, "used": "accepted"}, name
    # A changed ciphertext that is opened, not refused, still fails the family, under a changed tag and under
    # changed associated data alike.
    for lie in ("AES-GCM opens a changed tag", "AES-GCM opens a changed tag when there is no associated data",
                "AES-GCM opens under other associated data"):
        assert seen["lies"][lie]["families"]["aead"] == "failed", lie
        assert seen["lies"][lie]["refused"] == REFUSED, lie


def test_without_platform_crypto_the_page_gets_the_accessors_error_and_nothing_is_dropped(seen):
    p = seen["platform"]
    assert p["without"] == "CRYPTO_UNAVAILABLE @ subtle"
    assert p["the_accessors_own_error"] is True
    assert p["report_without"] == {f: "unavailable" for f in PLACES}
    assert p["with"] == "accepted"
    assert p["report_with"] == {f: "passed" for f in PLACES}
    assert p["without_again"] == "CRYPTO_UNAVAILABLE @ subtle"
    # Crypto that goes away while a family checks itself has not failed the check: the family is asked again.
    assert p["midway"][0].startswith("CRYPTO_UNAVAILABLE @ ") and p["midway"][1] == "accepted"


def test_each_use_resolves_to_its_suites_components(seen):
    table = seen["selection"]["table"]
    uses = seen["selection"]["uses"]
    assert set(uses) == set(table)
    unlisted = {use: entry["unlisted"] for use, entry in table.items() if "unlisted" in entry}
    assert unlisted == UNLISTED
    for use, entry in table.items():
        suite = crypto_suites.REGISTRY.by_name(entry["suite"])
        if use in _reserved(table):
            assert uses[use] == {family: "CRYPTO_UNAVAILABLE @ provider.reserved" for family in FAMILIES}, use
            continue
        expected = {}
        for family in FAMILIES:
            if family in ("kem", "kem-hybrid"):
                key = suite if suite.kind == "key" else (
                    crypto_suites.REGISTRY.by_name(suite.key_suite) if suite.key_suite else None)
                # A use of one key type gets nothing from the other's provider.
                other = key and (key.name == "dv-key-mlkem1024-p384-cg") != (family == "kem-hybrid")
                expected[family] = "CRYPTO_UNAVAILABLE @ provider.keySuite" if not key else (
                    f"CRYPTO_UNAVAILABLE @ provider.{family}" if other else key.name)
                continue
            algs = [c.alg for c in suite.components if c.role == family]
            if len(algs) == 1 and algs[0].startswith(NAMED_ELSEWHERE):
                expected[family] = f"CRYPTO_UNAVAILABLE @ provider.{family}"
            elif len(algs) == 1:
                expected[family] = algs[0]
            elif not algs and family in UNLISTED.get(use, {}):
                expected[family] = UNLISTED[use][family]
            else:
                expected[family] = "CRYPTO_UNAVAILABLE @ provider.component"
        assert uses[use] == expected, use
    assert seen["selection"]["unknown_use"] == "CRYPTO_UNAVAILABLE @ provider.use"
    assert seen["selection"]["kem_output_length"] == 97
    assert seen["selection"]["hybrid_lengths"] == [1665, 1665]


def test_an_unlisted_algorithm_is_only_for_a_role_its_suite_has_no_component_of(seen):
    """An unlisted algorithm is read only where the suite lists nothing for its role. Beside a component of that
    role it would never run, and the table would claim the suite leaves out what the registry names."""
    for use, entry in seen["selection"]["table"].items():
        roles = {c.role for c in crypto_suites.REGISTRY.by_name(entry["suite"]).components}
        assert not roles & set(entry.get("unlisted", {})), (use, sorted(roles & set(entry["unlisted"])))


def test_each_transcript_proof_takes_its_sha256_from_its_suite(seen):
    """The key-update and the key-change proofs hash a transcript; their suites name that SHA-256, so neither
    use falls back to an algorithm the table lists for it."""
    table = seen["selection"]["table"]
    for use in ("proof.key-update", "proof.key-change"):
        assert "unlisted" not in table[use], use
        suite = crypto_suites.REGISTRY.by_name(table[use]["suite"])
        assert [(c.alg, c.spec) for c in suite.components if c.role == "hash"] == [("SHA-256", "FIPS 180-4")], use
        assert seen["selection"]["uses"][use]["hash"] == "SHA-256", use


def test_the_table_of_uses_cannot_be_changed_by_the_page(seen):
    """The module exports its table of uses; an entry changed on the page would send a use to another suite."""
    table = seen["selection"]["table"]
    assert seen["selection"]["frozen"] == {
        "table": True, "entries": True, "unlisted": True, "with_unlisted": len(UNLISTED),
        "suite_after_assignment": table["wrap.direct"]["suite"],
        "unlisted_after_assignment": UNLISTED["wrap.proofkey"]["hash"],
        "added_refused": True,
    }


def test_every_suite_the_browser_modules_implement_has_a_use_and_no_other_suite_does(seen):
    browser = {s.name for s in crypto_suites.REGISTRY.suites
               if {"static/js/ecc_crypto.js", "static/js/call_primitives.js"} & set(s.source)}
    table = seen["selection"]["table"]
    reserved = _reserved(table)
    assert reserved <= MAY_BE_RESERVED
    assert {entry["suite"] for use, entry in table.items() if use not in reserved} == browser


def test_the_registry_decides_and_a_reserved_suite_resolves_to_nothing(seen):
    r = seen["registry"]
    reserved = "CRYPTO_UNAVAILABLE @ provider.reserved"
    assert r["reserved_suite"] == {"aead": reserved, "kem": reserved, "kdf": reserved, "other_use": "AES-256-GCM"}
    assert r["reserved_key_suite"] == {"kem_of_a_wrap": reserved, "kem_of_the_key": reserved,
                                       "aead_of_a_wrap": "AES-256-GCM"}
    component = "CRYPTO_UNAVAILABLE @ provider.component"
    assert r["two_components"] == {"aead": component, "kdf": "HKDF-SHA256"}
    assert r["no_component"] == {"aead": component, "hash": component}
    assert r["no_registry"] == "CRYPTO_UNAVAILABLE @ provider.registry"


def _key(type_, extractable, algorithm, usages):
    return {"type": type_, "extractable": extractable, "algorithm": algorithm, "usages": sorted(usages)}


def _usages_sorted(keys):
    """The order of a key's usages is the platform's: one Node keeps the order they were asked in, another sorts
    them. Which usages a key has is what the provider decides, so the keys are compared with their usages sorted."""
    return {name: {**key, "usages": sorted(key["usages"])} if isinstance(key, dict) and "usages" in key else key
            for name, key in keys.items()}


READ_ONLY = "CRYPTO_UNAVAILABLE @ provider.readOnly"


def _read_only(entry) -> bool:
    """A use this build only reads: its suite, or the key suite that names, has a read-only status."""
    suite = crypto_suites.REGISTRY.by_name(entry["suite"])
    named = [suite] + ([crypto_suites.REGISTRY.by_name(suite.key_suite)] if suite.key_suite else [])
    return any(s.status in READ_ONLY_STATUSES for s in named)


def test_nothing_is_written_under_a_suite_this_build_only_reads(seen):
    """The statuses are the server's own and `deprecated`, and the direction is the server's. A refused write asks the
    platform for nothing, not even the family's self-test, and every other write of every use is let through.

    (mutation: leave `disabled` out of the statuses, look at the use's suite and not at its key suite, take `wrap`
    out of the writes, or refuse after the self-test -> red.)
    """
    d = seen["direction"]
    # A server setting may still select a deprecated suite; none selects one of the browser's.
    assert set(d["statuses"]) == READ_ONLY_STATUSES | {"deprecated"}
    assert d["writes"] == {"kem": ["generate", "encapsulate"], "kem-hybrid": ["generate", "encapsulate"],
                           "aead": ["generate", "seal"], "key-wrap": ["wrap"]}
    table = seen["selection"]["table"]
    read_only = {use for use, entry in table.items() if _read_only(entry)}
    assert read_only == {"wrap.direct.legacy", "wrap.team.legacy", "wrap.teampriv.legacy", "content.legacy",
                         "name.legacy"}
    assert read_only < set(d["shipped"]["uses"])
    for use, answers in d["shipped"]["uses"].items():
        assert set(answers.values()) == {"refused" if use in read_only else "let through"}, (use, answers)
    assert d["shipped"]["askedByRefused"] == 0
    for status in ("legacy-read-only", "disabled", "deprecated"):
        assert set(d[status].values()) == {"refused"}, status
    assert set(d["allowed"].values()) == {"let through"}
    # An experimental suite is behind a choice this build does not offer: it is not reached at all, neither to write
    # nor to read, by its own status or by its key suite's.
    assert d["experimental"] == {"its own": "CRYPTO_UNAVAILABLE @ provider.experimental",
                                 "its key suite": "CRYPTO_UNAVAILABLE @ provider.experimental", "allowed": "accepted"}
    assert set(d["key_suite"].values()) == {"refused"}


def test_every_use_of_aes_gcm_takes_a_twelve_byte_nonce_and_no_other(seen):
    """The platform takes any non-empty IV; the provider refuses every length but 12, sealing and opening, for
    every use whose suite has an AES-GCM component. A use this build only reads opens by the same rule, and its
    sealing is refused before the nonce is looked at."""
    n = seen["nonces"]
    aead_uses = [use for use, bound in seen["selection"]["uses"].items() if bound["aead"] == "AES-256-GCM"]
    assert sorted(n) == sorted(aead_uses) and len(n) >= 10
    for use, row in n.items():
        read_only = _read_only(seen["selection"]["table"][use])
        wrong_length = "uncoded TypeError: AES-256-GCM takes a 12-byte nonce"
        for length in (0, 1, 8, 11, 13, 16, 32):
            for op in (f"seal {length}", f"open {length}", f"open {length} as a buffer"):
                want = READ_ONLY if read_only and op.startswith("seal") else wrong_length
                assert row[op].startswith(want), (use, op, row[op])
        assert row["seal 12"] == (READ_ONLY if read_only else "accepted"), (use, row)
        assert row["open 12"] == row["open 12 as a buffer"] == "accepted", (use, row)

    gcm = {"name": "AES-GCM", "length": 256}
    ecdh = {"name": "ECDH", "namedCurve": "P-384"}
    hmac_ = {"name": "HMAC", "length": 256, "hash": "SHA-256"}
    k = _usages_sorted(seen["keys"])
    assert k["aead_import_secret"] == _key("secret", False, gcm, ["decrypt"])
    assert k["aead_import_two"] == _key("secret", True, gcm, ["encrypt", "decrypt"])
    assert k["aead_import_two_reversed"] == _key("secret", True, gcm, ["decrypt", "encrypt"])
    assert k["aead_generate"] == _key("secret", True, gcm, ["encrypt", "decrypt"])
    assert k["hkdf_to_aead"] == _key("secret", False, gcm, ["encrypt"])
    assert k["hkdf_to_key_wrap"] == _key("secret", False, {"name": "AES-KW", "length": 256}, ["unwrapKey"])
    assert k["hkdf_to_mac"] == _key("secret", False, hmac_, ["sign"])
    assert k["pbkdf2_to_aead"] == _key("secret", False, gcm, ["encrypt", "decrypt"])
    assert k["mac_import"] == _key("secret", False, hmac_, ["sign"])
    assert k["kem_generate_private"] == _key("private", True, ecdh, ["deriveKey", "deriveBits"])
    assert k["kem_generate_public"] == _key("public", True, ecdh, [])
    assert k["kem_private_not_extractable"] == _key("private", False, ecdh, ["deriveBits"])
    assert k["kem_private_extractable"] == _key("private", True, ecdh, ["deriveKey", "deriveBits"])
    for name in ("kem_public_raw", "kem_public_spki", "kem_public_of_private"):
        assert k[name] == _key("public", True, ecdh, []), name
    assert k["kem_encapsulate"] == {"kem_output_length": 97, "kem_output_is_bytes": True, "shared_length": 48,
                                    "agrees": True}
    assert k["key_unwrap"] == _key("secret", True, gcm, ["encrypt", "decrypt"])


def test_a_provider_offers_every_method_of_its_family(seen):
    i = seen["interfaces"]
    assert i["lacking_a_method"] == "uncoded TypeError: webcrypto-hmac has no compute"
    assert i["without_a_family"] == "CRYPTO_UNAVAILABLE @ provider.hash"
    # A set made without the library lists the providers it was given: the platform's, all but the one taken out.
    assert i["without_a_family_report"] == {f: "passed" for f in PLACES if f not in ("hash", "kem-hybrid")}
    assert i["no_accessor"] == "uncoded TypeError: a provider set needs a subtle accessor"
    assert set(i["interfaces"]) == set(FAMILIES)
    assert set(i["webcrypto"]) == set(PLACES)
    for place, provider in i["webcrypto"].items():
        assert provider["family"] == place.replace("-sha384", "")
        assert " ".join(provider["library"]) == (BY_WEBCRYPTO if place == "kem-hybrid" else "WebCrypto platform")
    claims = {place: provider["claims"] for place, provider in i["webcrypto"].items()}
    assert claims == {
        "kem": ["dv-key-p384"], "kem-hybrid": ["dv-key-mlkem1024-p384-cg"], "mac": ["HMAC-SHA256"],
        "kdf": ["HKDF-SHA256", "PBKDF2-HMAC-SHA256"], "aead": ["AES-256-GCM"], "key-wrap": ["AES-256 key wrap"],
        "hash": ["SHA-256"], "kdf-sha384": ["HKDF-SHA384"], "mac-sha384": ["HMAC-SHA384"], "hash-sha384": ["SHA-384"]}


def test_only_the_hybrid_key_type_asks_for_the_library_and_a_page_without_it_loses_nothing_else(seen):
    """The library is a file of its own that a page fetches when it first needs it. Without it, or with one that
    lacks a part, the hybrid key type is unavailable and every other provider works; a later try may find it.

    (mutation: keep the first failure, load the library in another provider, or skip the check of its parts -> red.)
    """
    late = seen["library"]
    for name in ("none", "an empty one", "one without ML-KEM", "one without SHA-3"):
        assert late[name]["used"] == "CRYPTO_UNAVAILABLE @ provider.load", name
        assert late[name]["families"] == {f: "unavailable" if f == "kem-hybrid" else "passed" for f in PLACES}, name
    assert (late["asked_by_the_others"], late["asked_once_used"]) == (0, 1)
    assert late["late"] == ["CRYPTO_UNAVAILABLE @ provider.load", "accepted", 2]


def test_a_scalars_public_point_is_found_in_the_ways_the_engines_have_or_not_at_all(seen):
    """The platform works out a scalar's public point in steps. An engine that takes no private key without a point
    gets the scalar beside the curve's generator, for the two steps that find the right point and for nothing else.
    Where a step is refused or answers wrongly the hybrid key type fails its self-test and is not used.

    (mutation: skip the check of the candidate's signature, drop the second form of the scalar, use that form for a
    key that is kept, or drop the scalar's point from the self-test -> red.)
    """
    good = {"result": "passed", "same_key": True, "opens": True}
    failed = {"result": "failed"}
    assert seen["scalar_points"] == {
        "takes every step": {**good, "placeholders": []},
        "takes no private key without a point": {
            **good, "placeholders": [["ECDH", False, "deriveBits"], ["ECDSA", False, "sign"]]},
        "has no ECDSA": failed, "takes no private key without its own point": failed,
        "verifies nothing": failed, "verifies everything": failed}


def test_a_hybrid_key_or_kem_output_in_a_wrong_form_reaches_nothing(seen):
    """A recipient's key: its length, every one of ML-KEM's 1,024 coefficients below 3329, and a P-384 point on the
    curve. A KEM output: its length and its point. A wrong one is refused before the platform or the library sees a
    byte, and before a random byte is drawn.

    (mutation: drop the length, the bound on either coefficient of a pair, or checkPoint -> red.)
    """
    k = seen["hybrid_keys"]
    assert (len(k["key"]), len(k["sealing"]), len(k["output"]), len(k["opening"])) == (28, 28, 15, 15)
    for part in ("key", "sealing", "output", "opening"):
        for name, answer in k[part].items():
            assert answer["answer"].startswith("uncoded TypeError"), (part, name, answer)
            assert answer["asked"] == 0, (part, name)
    assert set(k["good"]) == {"coefficient 0 is 3328", "coefficient 1 is 3328", "coefficient 1023 is 3328",
                              "its own key", "its own output"}
    assert all(answer["answer"] == "accepted" for answer in k["good"].values()), k["good"]
    assert k["a_copy"] is True
    # Two seals to one key share neither half nor secret; a changed ciphertext gives another secret and no error.
    assert k["fresh"] is k["implicit"] is k["right"] is k["another_key"] is True


def test_a_seed_gives_a_key_only_when_its_scalar_is_one(seen):
    """The scalar is taken as it is: zero and the order and above are no key, so a seed that expands to one gives
    none, and a new key is drawn again, a few times and no more.

    (mutation: reduce the scalar by the order, take the order itself, or keep the first seed -> red.)
    """
    s = seen["seeds"]
    assert [row["key"] for row in s["scalars"].values()] == [row["expected"] for row in s["scalars"].values()]
    good = [row for row in s["scalars"].values() if row["key"]]
    assert len(good) == 3 and len(s["scalars"]) == 8
    for row in good:
        point = ec.derive_private_key(int(row["scalar"], 16), ec.SECP384R1()).public_key().public_numbers()
        assert _h(row["point"]) == b"\x04" + point.x.to_bytes(48, "big") + point.y.to_bytes(48, "big")
    assert set(s["lengths"].values()) == {"uncoded TypeError: a hybrid seed is 32 bytes"} and len(s["lengths"]) == 4
    assert s["redrawn"] == {"draws": 3, "a_key": "object", "seeds_left": 0, "first_byte": 1}
    assert s["never"] == {"answer": "uncoded TypeError: the random source gives no hybrid key", "draws": 4}


def test_no_array_that_held_a_secret_keeps_it_and_a_private_key_shows_none(seen):
    """Every array the library or the platform was given or gave with a secret in it is zero once the operation ends:
    the seed's expansion, ML-KEM's private key and shared secrets, the combiner's input, the encodings of a private
    scalar, and the bytes the caller drew. A private key is an empty frozen object: the seed is not on it, and a
    copy of it is no key.

    (mutation: drop any one of the fills, or put the seed on the handle -> red.)
    """
    s = seen["secrets"]
    assert set(s["arrays"]) == {"PKCS#8", "expansion", "ML-KEM key", "message", "ML-KEM secret", "combiner input",
                                "draw"}
    assert all(count > 0 for count in s["arrays"].values()), s["arrays"]
    assert s["left"] == {name: 0 for name in s["arrays"]}
    assert s["handle"]["frozen"] is True and s["handle"]["shows_the_seed"] is False
    no_key = "uncoded TypeError: not a hybrid private key of this page"
    assert s["a_copy"] == s["another_page"] == s["made_up"] == no_key
    assert s["a_returned_seed_is_a_copy"] is True
    assert s["forgotten"] == [no_key, no_key]


def test_a_classical_private_key_has_one_form(seen):
    """The 185-byte PKCS#8 with the public point, and the point is the scalar's own. Every other encoding of the same
    key is refused when read; a writer makes the one form from whatever an engine exports.

    (mutation: read the point from the bytes, or compare fewer than all of them -> red.)
    """
    c = seen["classical"]
    assert len(c["refused"]) == 13
    assert set(c["refused"].values()) <= {"uncoded TypeError: not the one form of this key",
                                          "uncoded TypeError: not a P-384 private key"}
    assert c["read"]["point"] is True and c["read"]["length"] == 185
    assert _usages_sorted({"key": c["read"]["key"]})["key"] == _key(
        "private", False, {"name": "ECDH", "namedCurve": "P-384"}, ["deriveBits"])
    assert c["written"] == {"the one form": True, "without its public point": True, "with curve parameters": True,
                            "without its first zero": True, "in full": True, "with a zero more": True}
    assert len(c["not_written"]) == 7
    assert all(answer.startswith("uncoded TypeError") for answer in c["not_written"].values()), c["not_written"]


def test_the_module_reaches_the_platform_only_through_its_accessor():
    source = MODULE.read_text(encoding="utf-8")
    assert "Math.random" not in source
    assert "getRandomValues" not in source
    assert "window" not in source
    assert not re.search(r"\bcrypto\.subtle\b", source)
    assert "globalThis" not in source


def test_each_suite_is_named_once_in_the_module(seen):
    source = MODULE.read_text(encoding="utf-8")
    for entry in seen["selection"]["table"].values():
        assert len(re.findall(r"'" + re.escape(entry["suite"]) + r"'", source)) == 1, entry["suite"]


_PLATFORM_CALLS = ("encrypt", "decrypt", "sign", "verify", "digest", "generateKey", "deriveKey", "deriveBits",
                   "importKey", "exportKey", "wrapKey", "unwrapKey")

# The client's helpers that take the use they serve as their first argument.
_USE_FIRST = ("_sha256", "_hkdf32", "_hmacSha256", "_deriveV2WrappingKey", "_v2SealBytes", "_v2SealToPublicKey",
              "_v2Open", "_deriveWrappingKey", "_deriveTeamPrivWrappingKey", "_deriveKeyFromPassword",
              "_unwrapKeyWithAESKW")


def test_the_client_reaches_the_platform_crypto_only_through_the_providers():
    """The client hands its accessor to the providers and calls nothing on the platform itself, so every
    primitive it runs is one a provider checked against the published answers before first use."""
    source = CLIENT.read_text(encoding="utf-8")
    assert re.findall(r"\bthis\._subtle\(\)", source) == ["this._subtle()"]
    assert "subtle: () => this._subtle()," in source
    assert not re.search(r"\b_?subtle\(\)\s*\.", source)
    assert not re.search(r"\bsubtle\s*\.\s*(?:" + "|".join(_PLATFORM_CALLS) + r")\b", source)


def test_the_client_names_a_use_at_every_call_and_every_use_is_named(seen):
    """Each call into the providers, and each helper that passes a use on, names a use the providers know or
    passes on the one it was given; and every use in the table is one the client names somewhere, so the
    table holds no use nobody runs. The client names uses, never suites: the table turns one into the other."""
    source = CLIENT.read_text(encoding="utf-8")
    uses = set(seen["selection"]["uses"])
    sites = re.compile(
        r"this\._crypto\(\)\.(?:kem|hybridKem|kdf|mac|aead|keyWrap|hash|suiteName)\((?P<call>[^)]*)\)"
        r"|this\.(?:" + "|".join(_USE_FIRST) + r")\((?P<helper>[^,)]*)"
        r"|\b(?:const )?use = (?P<chosen>[^;]*);")
    named, passed_on, calls = set(), 0, 0
    for site in sites.finditer(source):
        calls += 1
        arg = (site.group("call") or site.group("helper") or site.group("chosen") or "").strip()
        literals = re.findall(r"'([^']*)'", arg)
        if site.group("chosen") is not None:
            chosen = [name for name in literals if name in uses]
            assert chosen, site.group(0)
            # A literal that is not a use must be one the choice compares against, never one it picks.
            assert all(f"=== '{name}'" in arg for name in literals if name not in uses), site.group(0)
            named.update(chosen)
        elif arg in ("use", "kdfUse", "wrap.use"):
            # A use given by the caller, or one the tables below name: a key derivation of version 2, a wrap of 3.
            passed_on += 1
        else:
            assert len(literals) == 1 and arg == f"'{literals[0]}'" and literals[0] in uses, site.group(0)
            named.add(literals[0])
    # The version-2 envelope derives a slot with the use its KDF suite id names in this table.
    (table,) = re.findall(r"PRIV_ENVELOPE_V2_KDF_USES = Object\.freeze\(\{([^}]*)\}\)", source)
    table_uses = re.findall(r"'([^']*)'", table)
    assert table_uses and all(name in uses for name in table_uses), table
    named.update(table_uses)
    # So do the wraps of notes, one use for each key type, and those of the calendar.
    (table,) = re.findall(r"V4_WRAPS = Object\.freeze\(\{(.*?)\n        \}\)", source, flags=re.S)
    wraps = re.findall(r"\[(0x[0-9a-f]{4}), '([^']*)', (?:'([^']*)'|this\.(\w+))\]", table)
    assert len(wraps) == 9 == table.count("0x"), table
    for number, name, label, constant in wraps:
        suite = crypto_suites.REGISTRY.by_name(seen["selection"]["table"][name]["suite"])
        label = label or re.search(rf"this\.{constant} = '([^']*)';", source).group(1)
        # A suite to a P-384 key names no info string; the frozen vectors hold it (tests/test_note_format_js.py).
        assert (suite.id, suite.params.get("info_label", label)) == (number, label), name
        named.add(name)
    # The wraps of version 3 have one reader and one writer, which take each kind's use from this table.
    (table,) = re.findall(r"V3_WRAPS = Object\.freeze\(\{(.*?)\n        \}\)", source, flags=re.S)
    wraps = re.findall(r"\w+: Object\.freeze\(\[(0x[0-9a-f]{4}), '([^']*)', '([^']*)'\]\),", table)
    assert len(wraps) == 5 == table.count("0x"), table
    for number, name, label in wraps:
        suite = crypto_suites.REGISTRY.by_name(seen["selection"]["table"][name]["suite"])
        assert (suite.id, suite.params["info_label"]) == (number, label), name
        named.add(name)
    assert calls > 100 and passed_on > 20
    # The functions of a call are in a file of their own, over the same providers.
    calls_file = CALLS.read_text(encoding="utf-8")
    of_calls = set(re.findall(r"\.(?:hybridKem|kdf|mac|aead|hash)\('([^']*)'\)", calls_file))
    assert of_calls == {name for name in uses if name.startswith("call.")} and len(of_calls) == 3
    assert not named & of_calls
    assert named | of_calls == uses
    for suite in crypto_suites.REGISTRY.suites:
        assert suite.name not in source and suite.name not in calls_file, suite.name


def test_the_page_loads_the_registry_and_the_providers_before_the_crypto_module():
    index = INDEX.read_text(encoding="utf-8")
    tags = re.findall(r'<script src="/static/js/(crypto_suites|crypto_providers|ecc_crypto|app|call_primitives|call_crypto)'
                      rf'\.js{pf.QUERY}" {pf.INTEGRITY}></script>', index)
    # The functions of a call take the page's crypto module and app.js's loader of its library as they load.
    assert tags == ["crypto_suites", "crypto_providers", "ecc_crypto", "app", "call_primitives", "call_crypto"]
