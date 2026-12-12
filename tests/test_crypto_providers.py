"""The crypto providers: their known answers, the kem-dem wrap, and the set that chooses and checks them.

``app/core/crypto_providers/`` is where the server's suite code reaches a crypto library. These tests
hold that:

  * every provider passes its own known answers, and a provider that answers any one of them wrongly
    fails them;
  * a provider that fails is dropped, and what only it implemented is refused;
  * the kem-dem wrap reproduces every frozen version-2 wrap byte for byte, and refuses a wrap that
    should not open;
  * a wrap suite is sealed by the provider of the registry ``body`` it names, so an HPKE body fits the
    same interface;
  * a second provider that disagrees with the first stops every operation the set checks, always or one
    in N, and the report of it carries no key material.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import crypto_reference_vectors as reference
import server_proof_outputs
from app.core import crypto_providers as cp
from app.core import crypto_suites
from app.core.crypto_providers import interfaces
from app.core.crypto_providers import known_answers as kat
from app.core.crypto_providers.kem_dem import KemDemWrap
from app.core.crypto_providers.provider_set import ProviderSet
from app.core.crypto_providers.pyca import PycaAead, PycaKdf, PycaKem, PycaMac

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "crypto"
REG = crypto_suites.REGISTRY
P384 = REG.by_name("dv-key-p384")
DIRECT_V2 = REG.by_name("dv-wrap-direct-p384-gcm-v2")


def _flip(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 1])


def _scalar(hex_value: str) -> bytes:
    return bytes.fromhex(hex_value).rjust(48, b"\x00")


def _pyca_set(**overrides) -> ProviderSet:
    kem, kdf, aead = PycaKem(), PycaKdf(), PycaAead()
    families = {"kem": [kem], "kdf": [kdf], "mac": [PycaMac()], "aead": [aead],
                "wrap": [KemDemWrap(kem, kdf, aead)]}
    families.update(overrides)
    return ProviderSet(REG, **families)


# =================================================================================================
# Known answers
# =================================================================================================

def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 with the standard library: a second computation the provider does not share."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block = b"", b""
    for counter in range(1, -(-length // 32) + 1):
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
    return out[:length]


def test_each_known_answer_is_recomputed_outside_the_providers():
    assert _hkdf_sha256(kat.HKDF_SHA256_IKM, kat.HKDF_SHA256_SALT, kat.HKDF_SHA256_INFO,
                        len(kat.HKDF_SHA256_OKM)) == kat.HKDF_SHA256_OKM
    assert hmac.new(kat.HMAC_SHA256_KEY, kat.HMAC_SHA256_MESSAGE, hashlib.sha256).digest() == kat.HMAC_SHA256_TAG
    assert AESGCM(kat.AES_256_GCM_KEY).encrypt(kat.AES_256_GCM_NONCE, kat.AES_256_GCM_PLAINTEXT, None) == (
        kat.AES_256_GCM_SEALED)
    mine = ec.derive_private_key(int.from_bytes(kat.P384_SCALAR, "big"), ec.SECP384R1())
    assert mine.public_key().public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.UncompressedPoint) == kat.P384_POINT
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), kat.P384_PEER_POINT)
    assert mine.exchange(ec.ECDH(), peer) == kat.P384_SHARED


def test_the_kem_dem_known_answer_is_the_frozen_direct_wrap():
    """The wrap's known answer is the version-2 direct wrap the format was frozen with, laid out as a body."""
    vector = reference.load_unreleased_vector(FIXTURES / "direct-wrap-v2" / "direct-wrap-v2-baseline.json")
    i, expected = vector["inputs"], vector["expected"]
    context = reference._v2_direct_context(i["vault_id"], i["recipient_user_id"], i["dek_epoch"])
    wrapped = reference.b64d(expected["wrapped_dek_b64"])
    assert kat.KEM_DEM_SUITE == DIRECT_V2.name
    assert kat.KEM_DEM_RECIPIENT_SCALAR == _scalar(i["recipient_private_scalar_hex"])
    assert kat.KEM_DEM_INFO == reference.V2_INFO_DEK_DIRECT + b"\x00" + context
    assert kat.KEM_DEM_AAD == wrapped[:8] + context
    assert kat.KEM_DEM_BODY == reference.b64d(expected["ephemeral_public_key_b64"]) + wrapped[8:]
    assert kat.KEM_DEM_PLAINTEXT == bytes.fromhex(i["dek_hex"])


def test_the_providers_this_build_uses_passed_their_self_tests():
    report = cp.PROVIDERS.report()
    assert report["dropped"] == []
    assert {p["family"] for p in report["providers"]} == {"kem", "wrap", "kdf", "mac", "aead"}
    assert all(p["library"] == "pyca/cryptography" for p in report["providers"])


def _corrupt(provider, method: str, how):
    original = getattr(provider, method)
    setattr(provider, method, lambda *a, **k: how(original(*a, **k)))
    return provider


def _keygen_other_point(pair):
    return _flip(pair[0]), pair[1]


def _encapsulate_other_secret(pair):
    return pair[0], _flip(pair[1])


# Each case answers one check of a self-test wrongly and passes every other, so each check is needed.
SELF_TEST_BREAKERS = {
    "kem-keygen": lambda: _corrupt(PycaKem(), "keygen", _keygen_other_point),
    "kem-decapsulate": lambda: _corrupt(PycaKem(), "decapsulate", _flip),
    "kem-public-pem": lambda: _corrupt(PycaKem(), "public_from_pem", _flip),
    "kem-private-pem": lambda: _corrupt(PycaKem(), "secret_from_pem", _flip),
    "kem-encapsulate": lambda: _corrupt(PycaKem(), "encapsulate", _encapsulate_other_secret),
    "kem-check-public": lambda: _accepting_kem(),
    "kdf-derive": lambda: _corrupt(PycaKdf(), "derive", _flip),
    "mac-compute": lambda: _corrupt(PycaMac(), "compute", _flip),
    "aead-seal": lambda: _corrupt(PycaAead(), "seal", _flip),
    "aead-open": lambda: _corrupt(PycaAead(), "open", _flip),
    "aead-open-any-tag": lambda: _lenient_aead(),
    "aead-ignores-aad": lambda: _aead_ignoring_aad(seal=True, open_=True),
    "aead-opens-under-any-aad": lambda: _aead_ignoring_aad(seal=False, open_=True),
    "wrap-open": lambda: _corrupt(KemDemWrap(PycaKem(), PycaKdf(), PycaAead()), "open", _flip),
    "wrap-seal": lambda: _wrap_sealing_another_plaintext(),
    "wrap-any-tag": lambda: _wrap_opening_any_last_tag_byte(),
    "wrap-any-info": lambda: _wrap_ignoring_info(),
    "wrap-part": lambda: KemDemWrap(_accepting_kem(), PycaKdf(), PycaAead()),
}


def _accepting_kem():
    """A KEM that accepts any bytes as a public key. Nothing the kem-dem wrap does asks it."""
    kem = PycaKem()
    kem.check_public = lambda *a, **k: None
    return kem


def _lenient_aead():
    """An AEAD that opens a ciphertext whatever its tag. Its known answer's plaintext is zeros, so only the
    changed tag shows it."""
    aead = PycaAead()
    aead.open = lambda alg, key, nonce, ciphertext, aad: bytes(len(ciphertext) - 16)
    return aead


def _aead_ignoring_aad(*, seal: bool, open_: bool):
    """An AEAD that binds no associated data: when sealing, when opening, or both. Test Case 14 has none, so
    only Test Case 16 and the changed associated data show it."""
    aead = PycaAead()
    sealed, opened = aead.seal, aead.open
    if seal:
        aead.seal = lambda alg, key, nonce, plaintext, aad: sealed(alg, key, nonce, plaintext, b"")
    if open_ and seal:
        aead.open = lambda alg, key, nonce, ciphertext, aad: opened(alg, key, nonce, ciphertext, b"")
    elif open_:
        def open_any(alg, key, nonce, ciphertext, aad):
            try:
                return opened(alg, key, nonce, ciphertext, aad)
            except interfaces.OpenFailed:
                return opened(alg, key, nonce, ciphertext, kat.AES_256_GCM_AAD_AAD)
        aead.open = open_any
    return aead


def _wrap_sealing_another_plaintext():
    wrap = KemDemWrap(PycaKem(), PycaKdf(), PycaAead())
    seal = wrap.seal
    wrap.seal = lambda suite, public, info, aad, plaintext, **k: seal(suite, public, info, aad, _flip(plaintext), **k)
    return wrap


def _wrap_opening_any_last_tag_byte():
    """A wrap that opens a body whose last byte was changed, and refuses everything else as it should."""
    wrap = KemDemWrap(PycaKem(), PycaKdf(), PycaAead())
    opened = wrap.open

    def open_(suite, secret, info, aad, body):
        try:
            return opened(suite, secret, info, aad, body)
        except interfaces.OpenFailed:
            return opened(suite, secret, info, aad, _flip(body))
    wrap.open = open_
    return wrap


def _wrap_ignoring_info():
    """A wrap whose key does not depend on the caller's ``info``."""
    wrap = KemDemWrap(PycaKem(), PycaKdf(), PycaAead())
    key = wrap._key
    wrap._key = lambda kdf_alg, salt, shared, info: key(kdf_alg, salt, shared, kat.KEM_DEM_INFO)
    return wrap


@pytest.mark.parametrize("case", sorted(SELF_TEST_BREAKERS))
def test_a_provider_that_answers_wrongly_fails_its_self_test(case):
    provider = SELF_TEST_BREAKERS[case]()
    with pytest.raises(interfaces.SelfTestFailed):
        provider.self_test()


def test_a_provider_that_fails_its_self_test_is_dropped_and_what_only_it_implements_is_refused():
    broken = _corrupt(PycaKdf(), "derive", _flip)
    providers = _pyca_set(kdf=[broken])
    assert providers.dropped == ({"family": "kdf", "name": "pyca-hkdf", "error": "SelfTestFailed"},)
    proof = REG.by_name("dv-proof-registration-v1")
    with pytest.raises(interfaces.UnsupportedSuite):
        providers.kdf_for(proof)
    # The other families still answer, and a wrap built on the broken KDF fails its own self-test.
    assert providers.mac_for(proof).compute(b"k", b"m") == hmac.new(b"k", b"m", hashlib.sha256).digest()
    with pytest.raises(interfaces.UnsupportedSuite):
        _pyca_set(wrap=[KemDemWrap(PycaKem(), broken, PycaAead())]).wrap_for(DIRECT_V2)


def test_a_provider_that_raises_in_its_self_test_is_dropped_too():
    def no_library():
        raise RuntimeError("no library")
    kem = PycaKem()
    kem.self_test = no_library
    providers = _pyca_set(kem=[kem])
    assert providers.dropped == ({"family": "kem", "name": "pyca-ecdh", "error": "RuntimeError"},)
    with pytest.raises(interfaces.UnsupportedSuite):
        providers.kem_for(P384)


def test_report_at_startup_says_what_passed_and_what_was_dropped(monkeypatch):
    lines = []
    cp.report_at_startup(log=lines.append)
    assert lines == ["[OK] Crypto providers passed their known-answer self-tests: pyca/cryptography "
                     + __import__("cryptography").__version__]
    monkeypatch.setattr(cp, "PROVIDERS", _pyca_set(mac=[_corrupt(PycaMac(), "compute", _flip)]))
    lines.clear()
    cp.report_at_startup(log=lines.append)
    assert lines[1] == ("⚠ The crypto provider pyca-hmac failed its self-test (SelfTestFailed) and is not used; "
                        "what only it implements is refused")


def test_the_start_names_a_dropped_aead_provider_and_nothing_of_a_key(monkeypatch):
    """A stored mail password the server cannot open sends the operator to the server log: there, at start, is the
    name of the AES-GCM provider whose self-test failed, and nothing of its keys, nonces or answers."""
    aead = PycaAead()

    def fail():
        raise interfaces.SelfTestFailed(f"wrong answer under {kat.AES_256_GCM_AAD_KEY.hex()}")
    aead.self_test = fail
    monkeypatch.setattr(cp, "PROVIDERS", _pyca_set(aead=[aead]))
    lines = []
    cp.report_at_startup(log=lines.append)
    dropped = [line for line in lines if "failed its self-test" in line]
    assert dropped == ["⚠ The crypto provider pyca-aesgcm failed its self-test (SelfTestFailed) and is not used; "
                       "what only it implements is refused"]
    said = "\n".join(lines)
    for secret in (kat.AES_256_GCM_AAD_KEY, kat.AES_256_GCM_KEY, kat.AES_256_GCM_AAD_SEALED):
        assert secret.hex() not in said
    assert "wrong answer" not in said


def test_report_at_startup_never_raises(monkeypatch):
    monkeypatch.setattr(cp, "PROVIDERS", None)
    cp.report_at_startup(log=lambda line: None)


def test_the_server_reports_its_providers_at_start():
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    assert source.count("crypto_providers.report_at_startup()") == 1


# =================================================================================================
# The P-384 KEM
# =================================================================================================

def test_the_kem_reads_and_writes_keys_as_the_protocol_carries_them():
    kem = cp.PROVIDERS.kem_for(P384)
    public, secret = kem.keygen()
    assert len(public) == kem.kem_output_length() == 97 and public[0] == 0x04
    pem = kem.public_to_pem(public)
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----\n") and kem.public_from_pem(pem) == public
    secret_pem = kem.secret_to_pem(secret)
    assert secret_pem.startswith(b"-----BEGIN PRIVATE KEY-----\n") and kem.secret_from_pem(secret_pem) == secret
    output, shared = kem.encapsulate(public)
    assert kem.decapsulate(secret, output) == shared and len(shared) == 48


def test_the_kem_refuses_each_kind_of_wrong_key_with_its_own_error():
    kem = cp.PROVIDERS.kem_for(P384)
    keys = server_proof_outputs.public_keys()
    for name in ("x25519",):
        with pytest.raises(interfaces.OtherKeyType) as raised:
            kem.public_from_pem(keys[name].encode())
        assert raised.value.elliptic_curve is False
    for name in ("p256", "p521", "secp256k1"):
        with pytest.raises(interfaces.OtherKeyType) as raised:
            kem.public_from_pem(keys[name].encode())
        assert raised.value.elliptic_curve is True, name
    for name in ("not-a-pem", "empty", "truncated"):
        with pytest.raises(interfaces.NotAKey):
            kem.public_from_pem(keys[name].encode())
    for name in ("unknown-algorithm", "unknown-curve"):
        with pytest.raises(interfaces.KeyAlgorithmUnsupported) as raised:
            kem.public_from_pem(keys[name].encode())
        assert not isinstance(raised.value, (ValueError, TypeError)), name
    with pytest.raises(interfaces.NotAKey):
        kem.check_public(_flip(kat.P384_POINT))
    with pytest.raises(interfaces.NotAKey):
        kem.secret_from_pem(b"not a pem")
    # A point crosses the interface uncompressed only, as interfaces.py says, though the library reads more.
    compressed = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), kat.P384_POINT).public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    secret = PycaKem().keygen(P384, seed=kat.P384_SCALAR)[1]
    for wrong in (compressed, kat.P384_POINT[:-1], kat.P384_POINT + b"\x00", bytes([0x06]) + kat.P384_POINT[1:]):
        with pytest.raises(interfaces.NotAKey):
            kem.check_public(wrong)
        with pytest.raises(interfaces.NotAKey):
            kem.decapsulate(secret, wrong)
        with pytest.raises(interfaces.NotAKey):
            kem.encapsulate(wrong)
    p256 = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    with pytest.raises(interfaces.OtherKeyType):
        kem.secret_from_pem(p256)
    with pytest.raises(ValueError):
        kem.keygen(seed=bytes(47))


def test_refusals_of_key_material_are_value_errors_and_provider_failures_are_not():
    for cls in (interfaces.NotAKey, interfaces.OtherKeyType):
        assert issubclass(cls, interfaces.KeyRefused) and issubclass(cls, ValueError)
    for cls in (interfaces.UnsupportedSuite, interfaces.SelfTestFailed, interfaces.ProviderMismatch,
                interfaces.KeyAlgorithmUnsupported, interfaces.OpenFailed):
        assert issubclass(cls, interfaces.ProviderError)
        assert not issubclass(cls, (ValueError, TypeError)), cls


def test_a_suite_is_bound_to_the_providers_its_components_name():
    proof = REG.by_name("dv-proof-key-change-v1")
    assert cp.PROVIDERS.kem_for(proof).bound is P384
    assert cp.PROVIDERS.kdf_for(proof).bound == "HKDF-SHA256"
    assert cp.PROVIDERS.mac_for(proof).bound == "HMAC-SHA256"
    assert cp.PROVIDERS.aead_for(DIRECT_V2).bound == "AES-256-GCM"
    for refused in (lambda: cp.PROVIDERS.kem_for(REG.by_name("dv-key-mlkem1024-p384-cg")),
                    lambda: cp.PROVIDERS.kem_for(REG.by_name("dv-wrap-proofkey-gcm-v2")),
                    lambda: cp.PROVIDERS.kdf_for(P384),
                    lambda: cp.PROVIDERS.aead_for(proof),
                    lambda: cp.PROVIDERS.mac_for(REG.by_name("dv-jwt-hs384"))):
        with pytest.raises(interfaces.UnsupportedSuite):
            refused()


def test_a_write_under_a_suite_this_build_only_reads_is_refused_and_a_read_is_not():
    """A legacy-read-only suite is read and never written: a seal, an encapsulation or a key pair under it is
    refused before any provider runs; opening and decapsulating under it go on."""
    from app.core.crypto_providers.provider_set import READ_ONLY_STATUSES
    assert READ_ONLY_STATUSES == {"legacy-read-only", "disabled"}
    legacy_aead = REG.by_name("dv-content-server-gcm-0x10")
    legacy_wrap = REG.by_name("dv-wrap-teampriv-p384-gcm-v1")
    assert legacy_aead.status == legacy_wrap.status == "legacy-read-only"
    key, nonce = bytes(range(32)), bytes(12)
    sealed = cp.PROVIDERS.aead_for(DIRECT_V2).seal(key, nonce, b"plain", b"aad")
    aead = cp.PROVIDERS.aead_for(legacy_aead)
    with pytest.raises(interfaces.UnsupportedSuite, match="legacy-read-only"):
        aead.seal(key, nonce, b"plain", b"aad")
    assert aead.open(key, nonce, sealed, b"aad") == b"plain"
    kem = cp.PROVIDERS.kem_for(legacy_wrap)
    assert kem.bound is P384                     # the key suite itself is written; the wrap suite is not
    public, secret = cp.PROVIDERS.kem_for(P384).keygen()
    with pytest.raises(interfaces.UnsupportedSuite):
        kem.encapsulate(public)
    with pytest.raises(interfaces.UnsupportedSuite):
        kem.keygen()
    kem_output, shared = cp.PROVIDERS.kem_for(P384).encapsulate(public)
    assert kem.decapsulate(secret, kem_output) == shared


def test_a_kem_is_not_written_under_a_read_only_key_suite_its_written_suite_resolves_to():
    """The other half of the write rule: the wrap suite asked for may be written, and the key suite it resolves to
    is not. No shipped entry is such a pair, so the key suite is made read-only in a registry of the test's own."""
    import dataclasses

    class ReadOnlyKey:
        def by_name(self, name):
            suite = REG.by_name(name)
            return dataclasses.replace(suite, status="legacy-read-only") if name == P384.name else suite

    assert DIRECT_V2.status not in ("legacy-read-only", "disabled") and DIRECT_V2.key_suite == P384.name
    providers = _pyca_set()
    providers.registry = ReadOnlyKey()
    public, secret = providers.kem_for(P384).keygen()
    kem = providers.kem_for(DIRECT_V2)
    assert kem.bound.status == "legacy-read-only"
    with pytest.raises(interfaces.UnsupportedSuite, match="legacy-read-only"):
        kem.encapsulate(public)
    with pytest.raises(interfaces.UnsupportedSuite, match="legacy-read-only"):
        kem.keygen()
    kem_output, shared = providers.kem_for(P384).encapsulate(public)
    assert kem.decapsulate(secret, kem_output) == shared


def test_a_disabled_suite_is_read_and_not_written():
    import dataclasses
    disabled = dataclasses.replace(DIRECT_V2, status="disabled")
    key, nonce = bytes(range(32)), bytes(12)
    sealed = cp.PROVIDERS.aead_for(DIRECT_V2).seal(key, nonce, b"plain", b"")
    with pytest.raises(interfaces.UnsupportedSuite, match="disabled"):
        cp.PROVIDERS.aead_for(disabled).seal(key, nonce, b"plain", b"")
    assert cp.PROVIDERS.aead_for(disabled).open(key, nonce, sealed, b"") == b"plain"
    with pytest.raises(interfaces.UnsupportedSuite):
        cp.PROVIDERS.wrap_for(disabled).seal(bytes(97), b"info", b"aad", b"x")
    # Every status a suite in use may have that writes is written.
    for status in ("preferred", "allowed", "deprecated", "experimental"):
        written = dataclasses.replace(DIRECT_V2, status=status)
        assert cp.PROVIDERS.aead_for(written).seal(key, nonce, b"plain", b"") == sealed


# =================================================================================================
# The kem-dem wrap
# =================================================================================================

def _v2_cases():
    """Every frozen version-2 wrap: (name, suite, info, aad, plaintext, recipient scalar, entropy, wrap, point)."""
    cases = []
    for path in sorted((FIXTURES / "direct-wrap-v2").glob("direct-wrap-v2-*.json")):
        v = reference.load_unreleased_vector(path)
        i, e = v["inputs"], v["expected"]
        context = reference._v2_direct_context(i["vault_id"], i["recipient_user_id"], i["dek_epoch"])
        cases.append((path.stem, "dv-wrap-direct-p384-gcm-v2", reference.V2_INFO_DEK_DIRECT, 1, context,
                      bytes.fromhex(i["dek_hex"]), i["recipient_private_scalar_hex"], i, e["wrapped_dek_b64"],
                      e["ephemeral_public_key_b64"]))
    for path in sorted((FIXTURES / "team-wrap-v2").glob("team-*.json")):
        v = reference.load_unreleased_vector(path)
        i, e = v["inputs"], v["expected"]
        if "team_private_pkcs8_b64" in i:
            context = reference._v2_team_priv_context(i["vault_id"], i["recipient_user_id"])
            cases.append((path.stem, "dv-wrap-teampriv-p384-gcm-v2", reference.V2_INFO_TEAMPRIV, 3, context,
                          reference.b64d(i["team_private_pkcs8_b64"]), i["recipient_private_scalar_hex"], i,
                          e["wrapped_key_b64"], e["ephemeral_public_key_b64"]))
        else:
            context = reference._v2_team_dek_context(i["vault_id"], i["dek_epoch"])
            cases.append((path.stem, "dv-wrap-team-p384-gcm-v2", reference.V2_INFO_DEK_TEAM, 2, context,
                          bytes.fromhex(i["dek_hex"]), i["team_private_scalar_hex"], i, e["wrapped_dek_b64"],
                          e["ephemeral_public_key_b64"]))
    return cases


V2_CASES = _v2_cases()


def test_every_frozen_v2_wrap_is_a_case():
    assert len(V2_CASES) == 7
    assert {c[1] for c in V2_CASES} == {"dv-wrap-direct-p384-gcm-v2", "dv-wrap-team-p384-gcm-v2",
                                        "dv-wrap-teampriv-p384-gcm-v2"}


@pytest.mark.parametrize("case", V2_CASES, ids=[c[0] for c in V2_CASES])
def test_the_kem_dem_wrap_writes_and_reads_every_frozen_v2_wrap_byte_for_byte(case):
    _, suite_name, info_label, purpose, context, plaintext, recipient_hex, inputs, wrapped_b64, point_b64 = case
    suite = REG.by_name(suite_name)
    assert suite.params["purpose"] == purpose and suite.params["hkdf_info"].encode() == info_label
    kem = cp.PROVIDERS.kem_for(suite)
    public, secret = kem.keygen(seed=_scalar(recipient_hex))
    header = reference._v2_header(purpose)
    info, aad = info_label + b"\x00" + context, header + context
    entropy = _scalar(inputs["ephemeral_private_scalar_hex"]) + bytes.fromhex(inputs["nonce_hex"])
    wrap = cp.PROVIDERS.wrap_for(suite)
    body = wrap.seal(public, info, aad, plaintext, entropy=entropy)
    assert body[:97] == reference.b64d(point_b64)
    assert header + body[97:] == reference.b64d(wrapped_b64)
    assert wrap.open(secret, info, aad, body) == plaintext


@pytest.mark.parametrize("name", ["dv-wrap-index-p384-gcm-v2", "dv-wrap-linktoken-p384-gcm-v2"])
def test_the_wraps_with_no_frozen_vector_round_trip(name):
    suite = REG.by_name(name)
    wrap = cp.PROVIDERS.wrap_for(suite)
    public, secret = cp.PROVIDERS.kem_for(suite).keygen()
    info, aad = suite.params["hkdf_info"].encode() + b"\x00ctx", b"header"
    body = wrap.seal(public, info, aad, b"k" * 32, own_secret=secret)
    assert wrap.open(secret, info, aad, body) == b"k" * 32


def test_a_wrap_that_should_not_open_is_refused():
    wrap = cp.PROVIDERS.wrap_for(DIRECT_V2)
    public, secret = cp.PROVIDERS.kem_for(DIRECT_V2).keygen()
    other_public, other_secret = cp.PROVIDERS.kem_for(DIRECT_V2).keygen()
    body = wrap.seal(public, b"info", b"aad", b"k" * 32)
    for wrong in (lambda: wrap.open(secret, b"info", b"aad", _flip(body)),
                  lambda: wrap.open(secret, b"other", b"aad", body),
                  lambda: wrap.open(secret, b"info", b"other", body),
                  lambda: wrap.open(other_secret, b"info", b"aad", body),
                  lambda: wrap.open(secret, b"info", b"aad", body[:97 + 12 + 15])):
        with pytest.raises(interfaces.OpenFailed):
            wrong()
    with pytest.raises(interfaces.NotAKey):
        wrap.open(secret, b"info", b"aad", _flip(body[:97]) + body[97:])


@pytest.mark.parametrize("name", ["dv-wrap-direct-p384-aeskw-v1", "dv-wrap-team-p384-aeskw-v1",
                                  "dv-wrap-teampriv-p384-gcm-v1", "dv-wrap-direct-default-label",
                                  "dv-wrap-proofkey-gcm-v2", "dv-wrap-direct-mlkem1024-p384-v3"])
def test_a_wrap_suite_this_construction_is_not_is_refused(name):
    with pytest.raises(interfaces.UnsupportedSuite):
        cp.PROVIDERS.wrap_for(REG.by_name(name))


class HpkeP384Wrap(interfaces.WrapProvider):
    """A test-only body A provider: one HPKE base-mode seal over P-384, as pyca's HPKE does it."""

    name = "test-hpke"
    body = "hpke"
    _SUITE = hpke.Suite(hpke.KEM.P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)

    def __init__(self, registry):
        self.registry = registry

    def library(self):
        return ("pyca/cryptography", "test")

    def suites(self):
        return frozenset(s.name for s in self.registry.suites if s.body == self.body)

    def seal(self, suite, recipient_public, info, aad, plaintext, *, entropy=None):
        if aad:
            raise ValueError("an HPKE body takes no associated data")
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), recipient_public)
        return self._SUITE.encrypt(plaintext, peer, info=info)

    def open(self, suite, recipient_secret, info, aad, body):
        if aad:
            raise ValueError("an HPKE body takes no associated data")
        key = serialization.load_der_private_key(recipient_secret, password=None)
        try:
            return self._SUITE.decrypt(body, key, info=info)
        except Exception as exc:  # noqa: BLE001
            raise interfaces.OpenFailed("did not open") from exc

    def self_test(self):
        pass


def _registry_with_an_hpke_wrap():
    data = json.loads((ROOT / "docs" / "crypto-suites.json").read_text(encoding="utf-8"))
    data["suites"].append({
        "id": "0x02f0", "name": "dv-wrap-direct-hpke-p384-test", "kind": "wrap-direct", "status": "experimental",
        "summary": "A test-only HPKE body over P-384.", "key_suite": "dv-key-p384", "body": "hpke",
        "params": {"version": 3, "purpose": 1, "info_label": "dv-test-hpke", "length": 1721},
        "components": [{"role": "kem", "alg": "DHKEM(P-384, HKDF-SHA384)"}, {"role": "kdf", "alg": "HKDF-SHA384"},
                       {"role": "aead", "alg": "AES-256-GCM"}],
        "source": ["tests/test_crypto_providers.py"],
    })
    data["suites"].sort(key=lambda s: int(s["id"], 16))
    return crypto_suites.parse_registry(data)


def test_the_body_a_wrap_suite_names_picks_its_provider_through_the_same_interface():
    registry = _registry_with_an_hpke_wrap()
    kem, kdf, aead = PycaKem(), PycaKdf(), PycaAead()
    providers = ProviderSet(registry, kem=[kem], kdf=[kdf], aead=[aead],
                            wrap=[KemDemWrap(kem, kdf, aead, registry), HpkeP384Wrap(registry)])
    hpke_suite = registry.by_name("dv-wrap-direct-hpke-p384-test")
    assert providers.wrap_for(hpke_suite).primary.name == "test-hpke"
    assert providers.wrap_for(registry.by_name(DIRECT_V2.name)).primary.body == "kem-dem"
    public, secret = providers.kem_for(hpke_suite).keygen()
    wrap = providers.wrap_for(hpke_suite)
    body = wrap.seal(public, b"info", b"", b"k" * 32)
    assert wrap.open(secret, b"info", b"", body) == b"k" * 32
    with pytest.raises(ValueError):
        wrap.seal(public, b"info", b"aad", b"k" * 32)
    # Without a provider of its body, the suite is refused rather than sealed some other way.
    only_kem_dem = ProviderSet(registry, kem=[kem], kdf=[kdf], aead=[aead],
                               wrap=[KemDemWrap(kem, kdf, aead, registry)])
    with pytest.raises(interfaces.UnsupportedSuite):
        only_kem_dem.wrap_for(hpke_suite)


def test_the_body_alone_decides_even_where_the_other_construction_could_compute_the_suite():
    """An HPKE suite over algorithms the kem-dem code has (P-384, HKDF-SHA256, AES-256-GCM, a salt) is still
    not sealed by it: neither by its own choice of suites, nor by a provider of another body that claims it."""
    data = json.loads((ROOT / "docs" / "crypto-suites.json").read_text(encoding="utf-8"))
    twin = dict(next(s for s in data["suites"] if s["name"] == DIRECT_V2.name))
    twin.update({"id": "0x02f1", "name": "dv-wrap-direct-hpke-twin-test", "status": "experimental", "body": "hpke",
                 "source": ["tests/test_crypto_providers.py"]})
    # A body of hpke says what the registry asks of it (version 3, purpose, info label, size), salt kept.
    twin["params"] = dict(twin["params"], version=3, info_label="dv-test-twin", length=1721)
    for field in ("label", "label_field"):
        twin.pop(field, None)
    data["suites"] = sorted(data["suites"] + [twin], key=lambda s: int(s["id"], 16))
    registry = crypto_suites.parse_registry(data)
    kem, kdf, aead = PycaKem(), PycaKdf(), PycaAead()
    kem_dem = KemDemWrap(kem, kdf, aead, registry)
    assert twin["name"] not in kem_dem.suites() and DIRECT_V2.name in kem_dem.suites()

    class ClaimsEverything(KemDemWrap):
        def suites(self):
            return frozenset(s.name for s in self.registry.suites)

    providers = ProviderSet(registry, kem=[kem], kdf=[kdf], aead=[aead],
                            wrap=[ClaimsEverything(kem, kdf, aead, registry)])
    with pytest.raises(interfaces.UnsupportedSuite):
        providers.wrap_for(registry.by_name(twin["name"]))
    assert isinstance(providers.wrap_for(registry.by_name(DIRECT_V2.name)).primary, ClaimsEverything)


# =================================================================================================
# Primary and shadow
# =================================================================================================

class _Recorder:
    def __init__(self):
        self.events = []

    def __call__(self, event):
        self.events.append(event)


def _shadowed(cross_check="always", sample_every=100):
    """A set with a second pyca provider in each family, named apart, as the shadow."""
    def named(provider, name):
        provider.name = name
        return provider
    kem, kdf, aead = PycaKem(), PycaKdf(), PycaAead()
    kem2, kdf2 = named(PycaKem(), "shadow-ecdh"), named(PycaKdf(), "shadow-hkdf")
    aead2 = named(PycaAead(), "shadow-gcm")
    recorder = _Recorder()
    providers = ProviderSet(
        REG, kem=[kem, kem2], kdf=[kdf, kdf2], mac=[PycaMac(), named(PycaMac(), "shadow-hmac")], aead=[aead, aead2],
        wrap=[KemDemWrap(kem, kdf, aead), named(KemDemWrap(kem2, kdf2, aead2), "shadow-kem-dem")],
        cross_check=cross_check, sample_every=sample_every, on_mismatch=recorder)
    return providers, recorder


def _shadow(bound):
    assert bound.shadow is not None and bound.shadow is not bound.primary
    return bound.shadow


def test_an_agreeing_shadow_is_asked_and_the_answer_returned():
    providers, recorder = _shadowed()
    kem = providers.kem_for(P384)
    calls = []
    original = _shadow(kem).decapsulate
    kem.shadow.decapsulate = lambda *a: calls.append(1) or original(*a)
    public, secret = kem.keygen()
    output, shared = kem.encapsulate(public)
    assert kem.decapsulate(secret, output) == shared and calls == [1]
    assert recorder.events == [] and providers.mismatches == {}


def test_a_disagreeing_shadow_stops_the_operation_and_the_report_carries_no_key_material():
    providers, recorder = _shadowed()
    kem = providers.kem_for(P384)
    public, secret = kem.keygen()
    output, shared = kem.encapsulate(public)
    _corrupt(_shadow(kem), "decapsulate", _flip)
    with pytest.raises(interfaces.ProviderMismatch) as raised:
        kem.decapsulate(secret, output)
    assert recorder.events == [{"operation": "decapsulate", "suite": "dv-key-p384", "primary": "pyca-ecdh",
                                "shadow": "shadow-ecdh", "count": 1}]
    assert providers.mismatches[("decapsulate", "dv-key-p384")] == 1
    text = str(raised.value) + repr(recorder.events)
    for secret_bytes in (shared, _flip(shared), secret):
        assert secret_bytes.hex() not in text


def test_both_refusing_is_agreement_and_one_refusing_is_a_mismatch():
    providers, recorder = _shadowed()
    kem = providers.kem_for(P384)
    with pytest.raises(interfaces.NotAKey):
        kem.public_from_pem(b"not a pem")
    assert recorder.events == []
    _shadow(kem).check_public = lambda *a: None
    with pytest.raises(interfaces.ProviderMismatch):
        kem.encapsulate(_flip(kat.P384_POINT))
    assert recorder.events[0]["operation"] == "encapsulate"


def test_two_refusals_of_different_kinds_are_a_disagreement():
    """The shadow refuses a ciphertext as a key that is not a key, where the primary says it does not open."""
    providers, recorder = _shadowed()
    aead = providers.aead_for(DIRECT_V2)

    def not_a_key(*a, **k):
        raise interfaces.NotAKey("refused")
    _shadow(aead).open = not_a_key
    with pytest.raises(interfaces.ProviderMismatch):
        aead.open(bytes(32), bytes(12), bytes(20), b"")
    assert [e["operation"] for e in recorder.events] == ["open"]
    # The same refusal from both is still agreement, and the primary's refusal is the answer.
    _shadow(aead).open = PycaAead().open
    with pytest.raises(interfaces.OpenFailed):
        aead.open(bytes(32), bytes(12), bytes(20), b"")
    assert len(recorder.events) == 1


def test_the_operation_a_sample_checks_is_drawn_from_the_operating_systems_random_source():
    import secrets
    providers, _ = _shadowed(cross_check="sample", sample_every=5)
    assert providers._draw is secrets.randbelow


def _flipping(method):
    return lambda shadow: _corrupt(shadow, method, _flip)


def _refusing_every_public_key(shadow):
    def refuse(*a, **k):
        raise interfaces.NotAKey("refused")
    shadow.check_public = refuse


_KAT_SECRET = PycaKem().keygen(P384, seed=kat.P384_SCALAR)[1]
_KAT_SECRET_PEM = PycaKem().secret_to_pem(P384, _KAT_SECRET)

# Each operation the set checks: (bind, call, how the shadow is made to disagree). The wrap's seal and open
# are checked in the test after this one.
SHADOW_BREAKS = {
    "derive": (lambda p: p.kdf_for(DIRECT_V2), lambda b: b.derive(b"ikm", salt=b"s", info=b"i", length=32),
               _flipping("derive")),
    "compute": (lambda p: p.mac_for(REG.by_name("dv-proof-registration-v1")),
                lambda b: b.compute(b"key", b"message"), _flipping("compute")),
    "seal": (lambda p: p.aead_for(DIRECT_V2), lambda b: b.seal(bytes(32), bytes(12), b"p", b"a"), _flipping("seal")),
    "open": (lambda p: p.aead_for(DIRECT_V2),
             lambda b: b.open(bytes(32), bytes(12), AESGCM(bytes(32)).encrypt(bytes(12), b"p", b"a"), b"a"),
             _flipping("open")),
    "keygen": (lambda p: p.kem_for(P384), lambda b: b.keygen(), _refusing_every_public_key),
    "encapsulate": (lambda p: p.kem_for(P384), lambda b: b.encapsulate(kat.P384_POINT), _refusing_every_public_key),
    "decapsulate": (lambda p: p.kem_for(P384), lambda b: b.decapsulate(_KAT_SECRET, kat.P384_PEER_POINT),
                    _flipping("decapsulate")),
    "check_public": (lambda p: p.kem_for(P384), lambda b: b.check_public(kat.P384_POINT) is None,
                     _refusing_every_public_key),
    "public_from_pem": (lambda p: p.kem_for(P384),
                        lambda b: b.public_from_pem(server_proof_outputs.public_keys()["p384"].encode()),
                        _flipping("public_from_pem")),
    "public_to_pem": (lambda p: p.kem_for(P384), lambda b: b.public_to_pem(kat.P384_POINT),
                      _flipping("public_to_pem")),
    "secret_from_pem": (lambda p: p.kem_for(P384), lambda b: b.secret_from_pem(_KAT_SECRET_PEM),
                        _flipping("secret_from_pem")),
    "secret_to_pem": (lambda p: p.kem_for(P384), lambda b: b.secret_to_pem(_KAT_SECRET),
                      _flipping("secret_to_pem")),
}


@pytest.mark.parametrize("case", sorted(SHADOW_BREAKS))
def test_every_checked_operation_stops_on_a_disagreement(case):
    providers, recorder = _shadowed()
    bind, call, disagree = SHADOW_BREAKS[case]
    bound = bind(providers)
    assert call(bound)
    assert recorder.events == []
    disagree(_shadow(bound))
    with pytest.raises(interfaces.ProviderMismatch):
        call(bound)
    assert [e["operation"] for e in recorder.events] == [case]


def test_every_operation_the_set_checks_has_a_disagreement_case():
    """An operation added to the set's checks without a case here would be checked by nothing."""
    source = (ROOT / "app" / "core" / "crypto_providers" / "provider_set.py").read_text(encoding="utf-8")
    checked = set(re.findall(r'_agree\("(\w+)"', source))
    assert checked == set(SHADOW_BREAKS)


def test_a_wrap_is_checked_on_open_and_on_a_seal_to_ones_own_key():
    providers, recorder = _shadowed()
    wrap = providers.wrap_for(DIRECT_V2)
    public, secret = providers.kem_for(DIRECT_V2).keygen()
    body = wrap.seal(public, b"info", b"aad", b"k" * 32, own_secret=secret)
    assert wrap.open(secret, b"info", b"aad", body) == b"k" * 32
    _corrupt(_shadow(wrap), "open", _flip)
    with pytest.raises(interfaces.ProviderMismatch):
        wrap.open(secret, b"info", b"aad", body)
    with pytest.raises(interfaces.ProviderMismatch):
        wrap.seal(public, b"info", b"aad", b"k" * 32, own_secret=secret)
    # A seal to someone else's key runs on the primary alone.
    wrap.seal(public, b"info", b"aad", b"k" * 32)
    assert [e["operation"] for e in recorder.events] == ["open", "seal"]


def test_sample_checks_one_operation_in_n_and_off_checks_none():
    providers, recorder = _shadowed(cross_check="sample", sample_every=3)
    asked = []
    draws = iter([2, 1, 0, 1])

    def draw(n):
        asked.append(n)
        return next(draws)
    providers._draw = draw
    mac = providers.mac_for(REG.by_name("dv-proof-registration-v1"))
    _corrupt(_shadow(mac), "compute", _flip)
    mac.compute(b"key", b"1")
    mac.compute(b"key", b"2")
    with pytest.raises(interfaces.ProviderMismatch):
        mac.compute(b"key", b"3")
    mac.compute(b"key", b"4")
    assert len(recorder.events) == 1 and asked == [3, 3, 3, 3]
    providers, recorder = _shadowed(cross_check="off")
    mac = providers.mac_for(REG.by_name("dv-proof-registration-v1"))
    _corrupt(_shadow(mac), "compute", _flip)
    for n in range(5):
        mac.compute(b"key", bytes([n]))
    assert recorder.events == []


def test_a_report_that_fails_does_not_hide_the_mismatch():
    providers, _ = _shadowed()
    providers.on_mismatch = lambda event: 1 / 0
    mac = providers.mac_for(REG.by_name("dv-proof-registration-v1"))
    _corrupt(_shadow(mac), "compute", _flip)
    with pytest.raises(interfaces.ProviderMismatch):
        mac.compute(b"key", b"message")


def test_the_set_refuses_a_cross_check_mode_or_sample_it_does_not_know():
    for bad in ({"cross_check": "sometimes"}, {"sample_every": 0}, {"sample_every": True}, {"sample_every": 1.5}):
        with pytest.raises(ValueError):
            ProviderSet(REG, **bad)


def test_this_build_has_no_shadow():
    """One implementation per runtime until a second is added; the cross-check then needs no wiring."""
    for bound in (cp.PROVIDERS.kem_for(P384), cp.PROVIDERS.wrap_for(DIRECT_V2), cp.PROVIDERS.kdf_for(DIRECT_V2),
                  cp.PROVIDERS.aead_for(DIRECT_V2), cp.PROVIDERS.mac_for(REG.by_name("dv-proof-registration-v1"))):
        assert bound.shadow is None
    assert cp.PROVIDERS.cross_check == "always"
