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

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap

from app.core import crypto_suites
from app.core.crypto_providers.provider_set import READ_ONLY_STATUSES
from app.core.crypto_providers import known_answers as server

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "js" / "crypto_providers.js"
MODULE = ROOT / "static" / "js" / "crypto_providers.js"
CLIENT = ROOT / "static" / "js" / "ecc_crypto.js"
INDEX = ROOT / "static" / "index.html"
FAMILIES = ("kem", "kdf", "mac", "aead", "key-wrap", "hash")
REFUSED = "CRYPTO_UNAVAILABLE @ provider.selfTest"

# The algorithms a use runs that its suite does not list, each with its reason in the module.
UNLISTED = {
    "wrap.proofkey": {"hash": "SHA-256"},
    "check.lineage": {"hash": "SHA-256"},
}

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
    assert {r["family"]: r["result"] for r in seen["report"]} == {f: "passed" for f in FAMILIES}
    assert {r["family"]: r["name"] for r in seen["report"]} == {
        "kem": "webcrypto-ecdh", "kdf": "webcrypto-kdf", "mac": "webcrypto-hmac", "aead": "webcrypto-aead",
        "key-wrap": "webcrypto-aes-kw", "hash": "webcrypto-sha"}


def test_the_self_tests_make_no_key_and_draw_no_randomness(seen):
    """A page that fixes its random source in a test sees the same draws with the providers as without."""
    effects = seen["effects"]
    assert effects["generateKey"] == 0
    assert effects["getRandomValues"] == 0
    assert effects["report"] == {f: "passed" for f in FAMILIES}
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
])
def test_a_platform_that_answers_wrongly_loses_that_family_and_only_that_one(seen, lie):
    result = seen["lies"][lie]
    family = result["family"]
    assert result["families"] == {f: ("failed" if f == family else "passed") for f in FAMILIES}
    # Fails closed, every time, and never falls back to anything: no second provider exists.
    assert result["refused"] == result["refused_again"] == result["ready"] == REFUSED
    assert result["others"] == {f: "accepted" for f in FAMILIES if f != family}


def test_every_family_has_a_wrong_answer_its_self_test_catches(seen):
    assert {result["family"] for result in seen["lies"].values()} == set(FAMILIES)
    assert len(seen["lies"]) == 19


def test_no_point_off_the_curve_reaches_the_platform_in_any_form(seen):
    """One engine takes a point that is not on the curve and agrees a key with it, so the provider checks every point
    itself. The engine here takes any point: the family still passes, and it is never asked to import a bad one.

    (mutation: drop checkPoint from publicFromRaw, checkSpki from publicFromSpki or checkJwk from publicOfPrivate;
    drop the bound on x or on y, the equation, the length, the first byte or the SPKI head's comparison -> red.)
    """
    p = seen["points"]
    assert p["families"] == {f: "passed" for f in FAMILIES}
    assert (len(p["raw"]), len(p["spki"]), len(p["jwk"])) == (12, 14, 5)
    for form in ("raw", "spki", "jwk"):
        for name, seen_here in p[form].items():
            assert seen_here["answer"].startswith("uncoded TypeError"), (form, name, seen_here)
            assert seen_here["imports"] == 0, (form, name)
    assert set(p["good"]) == {"raw", "raw_as_a_buffer", "raw_inside_a_buffer", "raw_with_x_of_zero",
                              "raw_with_y_of_one", "spki", "jwk"}
    assert all(g == {"answer": "accepted", "imports": 1} for g in p["good"].values()), p["good"]
    assert p["head"] is True


def test_any_refusal_of_a_changed_ciphertext_passes_the_aead_self_test_and_an_opening_fails_it(seen):
    # A failed tag is OperationError on every supported engine, but the self-test does not depend on the name: an
    # engine that refused with another error would otherwise lock every zero-knowledge vault. The known answers
    # prove the engine right.
    assert set(seen["refusals"]) == {"AES-GCM refuses a changed ciphertext with a plain Error",
                                     "AES-GCM refuses a changed ciphertext with a TypeError",
                                     "AES-GCM refuses a changed ciphertext with a value that is not an Error"}
    for name, result in seen["refusals"].items():
        assert result == {"families": {f: "passed" for f in FAMILIES}, "used": "accepted"}, name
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
    assert p["report_without"] == {f: "unavailable" for f in FAMILIES}
    assert p["with"] == "accepted"
    assert p["report_with"] == {f: "passed" for f in FAMILIES}
    assert p["without_again"] == "CRYPTO_UNAVAILABLE @ subtle"


def test_each_use_resolves_to_its_suites_components(seen):
    table = seen["selection"]["table"]
    uses = seen["selection"]["uses"]
    assert set(uses) == set(table)
    unlisted = {use: entry["unlisted"] for use, entry in table.items() if "unlisted" in entry}
    assert unlisted == UNLISTED
    for use, entry in table.items():
        suite = crypto_suites.REGISTRY.by_name(entry["suite"])
        expected = {}
        for family in FAMILIES:
            if family == "kem":
                key = suite if suite.kind == "key" else (
                    crypto_suites.REGISTRY.by_name(suite.key_suite) if suite.key_suite else None)
                expected[family] = key.name if key else "CRYPTO_UNAVAILABLE @ provider.keySuite"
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


def test_every_suite_the_browser_module_implements_has_a_use_and_no_other_suite_does(seen):
    browser = {s.name for s in crypto_suites.REGISTRY.suites if "static/js/ecc_crypto.js" in s.source}
    used = {entry["suite"] for entry in seen["selection"]["table"].values()}
    assert used == browser
    assert all(crypto_suites.REGISTRY.by_name(name).status != "reserved" for name in used)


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
    """The statuses and the direction are the server's own. A refused write asks the platform for nothing, not even
    the family's self-test, and every other write of every use is let through.

    (mutation: leave `disabled` out of the statuses, look at the use's suite and not at its key suite, take `wrap`
    out of the writes, or refuse after the self-test -> red.)
    """
    d = seen["direction"]
    assert set(d["statuses"]) == READ_ONLY_STATUSES
    assert d["writes"] == {"kem": ["generate", "encapsulate"], "aead": ["generate", "seal"], "key-wrap": ["wrap"]}
    table = seen["selection"]["table"]
    read_only = {use for use, entry in table.items() if _read_only(entry)}
    assert read_only == {"wrap.direct.legacy", "wrap.team.legacy", "wrap.teampriv.legacy", "content.legacy",
                         "name.legacy"}
    assert read_only < set(d["shipped"]["uses"])
    for use, answers in d["shipped"]["uses"].items():
        assert set(answers.values()) == {"refused" if use in read_only else "let through"}, (use, answers)
    assert d["shipped"]["askedByRefused"] == 0
    for status in ("legacy-read-only", "disabled"):
        assert set(d[status].values()) == {"refused"}, status
    for status in ("deprecated", "allowed"):
        assert set(d[status].values()) == {"let through"}, status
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
    assert i["without_a_family_report"] == {f: "passed" for f in FAMILIES if f != "hash"}
    assert i["no_accessor"] == "uncoded TypeError: a provider set needs a subtle accessor"
    assert set(i["interfaces"]) == set(FAMILIES)
    for family, provider in i["webcrypto"].items():
        assert provider["family"] == family
        assert provider["library"] == ["WebCrypto", "platform"]
    assert i["webcrypto"]["kem"]["claims"] == ["dv-key-p384"]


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
        r"this\._crypto\(\)\.(?:kem|kdf|mac|aead|keyWrap|hash)\((?P<call>[^)]*)\)"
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
        elif arg in ("use", "kdfUse"):
            # A use given by the caller, or (for a key derivation) one the version-2 table below names.
            passed_on += 1
        else:
            assert len(literals) == 1 and arg == f"'{literals[0]}'" and literals[0] in uses, site.group(0)
            named.add(literals[0])
    # The version-2 envelope derives a slot with the use its KDF suite id names in this table.
    (table,) = re.findall(r"PRIV_ENVELOPE_V2_KDF_USES = Object\.freeze\(\{([^}]*)\}\)", source)
    table_uses = re.findall(r"'([^']*)'", table)
    assert table_uses and all(name in uses for name in table_uses), table
    named.update(table_uses)
    assert calls > 100 and passed_on > 20
    assert named == uses
    for suite in crypto_suites.REGISTRY.suites:
        assert suite.name not in source, suite.name


def test_the_page_loads_the_registry_and_the_providers_before_the_crypto_module():
    index = INDEX.read_text(encoding="utf-8")
    tags = re.findall(r'<script src="/static/js/(crypto_suites|crypto_providers|ecc_crypto)\.js\?v=\d{8}[a-z]"'
                      r' integrity="sha384-[A-Za-z0-9+/]+={0,2}"></script>', index)
    assert tags == ["crypto_suites", "crypto_providers", "ecc_crypto"]
