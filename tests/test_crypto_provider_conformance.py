"""Every crypto provider, against every suite it serves, from the vector files.

The providers check themselves when they load, against one published answer per algorithm. These tests
run them as the code that uses a suite does, over the whole grid: each provider, each suite in use it
would be chosen for, and each vector file for what it is bound to there; every case must give its
answer.

* The server's providers (``app/core/crypto_providers``): every provider of every family of
  ``PROVIDERS``, primary and shadow alike. A KEM, a KDF, a MAC and an AEAD are bound to one component
  of the suite (a KEM to the key type the suite names) and run the cases of the files of
  ``tests/fixtures/crypto/kat/`` for that component; a wrap provider is bound to the whole suite and
  runs the suite's frozen wraps.
* The browser's providers (``static/js/crypto_providers.js``), through ``tests/js/crypto_providers.js``
  under Node's WebCrypto: every use of the table of uses, every family it resolves, the same cases.
* A second implementation (``tests/crypto_second_lane.py``) checks the hash-based algorithms on random
  inputs, where one published answer per algorithm says little: a provider that gets one length or one
  key size wrong passes its self-test and fails here. The lane is checked first: it gives the published
  answers, agrees with the standard library, and tells a wrong answer from a right one.
* Every suite in use has a vector for each thing a provider would run for it, or is in ``OWED`` with
  what it lacks and why. A new suite with no vector fails until it is listed; a suite that gets one
  fails until it is taken off.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import random
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

import crypto_kat_vectors as vectors
import crypto_reference_vectors as reference
import crypto_second_lane as lane
from app.core import crypto_providers as cp
from app.core import crypto_suites
from app.core.crypto_providers import interfaces
from app.core.crypto_providers.kem_dem import KemDemWrap
from app.core.crypto_providers.pyca import PycaAead, PycaKdf, PycaKem, PycaMac
from app.core.crypto_providers.provider_set import READ_ONLY_STATUSES

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "js" / "crypto_providers.js"
FIXTURES = ROOT / "tests" / "fixtures" / "crypto"
REG = crypto_suites.REGISTRY

ECDH = "ecdh-p384-nist-cavp.json"
HKDF = "hkdf-sha256-rfc5869.json"
HMAC = "hmac-sha256-rfc4231.json"
GCM = "aes-256-gcm-mcgrew-viega.json"
KEY_WRAP = "aes-256-key-wrap-rfc3394.json"
PBKDF2 = "pbkdf2-hmac-sha256-rfc7914.json"
SHA256 = "sha-256-fips-180-2.json"
HKDF384 = "hkdf-sha384-wycheproof.json"
HMAC384 = "hmac-sha384-rfc4231.json"
SHA384 = "sha-384-nist-examples.json"
HYBRID = "mlkem1024-p384-cfrg-hybrid-kems.json"

BROWSER_FAMILIES = ("kem", "kem-hybrid", "kdf", "mac", "aead", "key-wrap", "hash")
BROWSER_METHODS = {"kem": "kem", "kem-hybrid": "hybridKem", "kdf": "kdf", "mac": "mac", "aead": "aead",
                   "key-wrap": "keyWrap", "hash": "hash"}
# The family that has each kem algorithm: the hybrid key type is no key of the platform, so it has its own.
KEM_FAMILY = {"ECDH P-384": "kem", "MLKEM1024-P384": "kem-hybrid"}

# A P-384 private key as PKCS#8 with no public key in it, less its 48-byte scalar, so the platform
# computes the public point from the scalar alone, as the CAVP case asks.
PKCS8_WITHOUT_PUBLIC = {"ECDH P-384": "304e020100301006072a8648ce3d020106052b81040022043730350201010430"}

# The family of each algorithm the second lane computes.
LANE_FAMILY = {"SHA-256": "hash", "HMAC-SHA256": "mac", "HKDF-SHA256": "kdf", "PBKDF2-HMAC-SHA256": "kdf",
               "SHA-384": "hash", "HMAC-SHA384": "mac", "HKDF-SHA384": "kdf"}


# ------------------------------------------------------------------------------------- the owed list

FERNET = ("aead", "Fernet (AES-128-CBC with HMAC-SHA256)")
_FERNET = ("Fernet is called through the cryptography library, not through a provider, and no published "
           "Fernet answer is kept as a vector file")
_ARGON2 = ("the password-hash interface is fixed, but nothing hashes through a provider yet, and no "
           "published Argon2id answer is kept as a vector file")
_SHA2_HMAC = ("session tokens are signed by the token library, not through a provider, and no published "
              "HMAC-SHA512 answer is kept as a vector file")
_SHA1_HMAC = ("one-time codes are computed outside the providers, and no published HMAC-SHA1 answer is kept "
              "as a vector file")
_SIGNATURE = ("the signature interface is fixed, but nothing verifies through a provider yet: the passkey "
              "and sign-in libraries verify these, and no published signature answer is kept as a vector file")
_ROUND_TRIP = ("no frozen wrap of this kind is kept: the kem-dem wrap is held byte for byte to the frozen "
               "direct, team and team-private wraps, and this suite only to a round trip "
               "(tests/test_crypto_providers.py)")
_PUSH = ("web push is encrypted and signed in app/core/web_push.py with the cryptography library, not through a "
         "provider; RFC 8291's own example is its vector there (tests/test_web_push.py), and no published P-256 "
         "or AES-128-GCM answer is kept as a vector file")
_SFRAME = ("the frames of a call are sealed in a worker of their own (static/js/call_frames.worker.js), not through a "
           "provider; RFC 9605's own values are its vectors there (tests/test_call_frames.py), and no published "
           "HKDF-SHA512 answer is kept as a vector file")
KEM_DEM_BODY = ("body", "kem-dem")
# A component that names no algorithm: the key derivation of the version-2 private-key envelope, which each
# envelope names in its passphrase slot. It is no algorithm to run or to keep a vector for; the suite an envelope
# names is run through its own use, with its own vectors.
NAMED_ELSEWHERE = "named by "

# Each suite in use that lacks a vector for something a provider would run for it: what it lacks (a
# component as (role, alg), or a body a wrap provider seals), and why.
OWED = {
    "dv-wrap-index-p384-gcm-v2": ((KEM_DEM_BODY,), _ROUND_TRIP),
    "dv-wrap-linktoken-p384-gcm-v2": ((KEM_DEM_BODY,), _ROUND_TRIP),
    "dv-content-server-fernet-stream": ((FERNET,), _FERNET),
    "dv-pwhash-argon2id-v19": ((("password-hash", "Argon2id"),), _ARGON2),
    "dv-sealed-secret-fernet": ((FERNET,), _FERNET),
    "dv-vault-key-seal-password-v1": ((FERNET,), _FERNET),
    "dv-vault-key-seal-master-v1": ((FERNET,), _FERNET),
    "dv-config-seal-pbkdf2-fernet": ((FERNET,), _FERNET),
    "dv-jwt-hs512": ((("mac", "HMAC-SHA512"),), _SHA2_HMAC),
    "dv-totp-sha1": ((("mac", "HMAC-SHA1"),), _SHA1_HMAC),
    "dv-passkey-es256": ((("signature", "ECDSA P-256 with SHA-256"),), _SIGNATURE),
    "dv-passkey-rs256": ((("signature", "RSASSA-PKCS1-v1_5 with SHA-256"),), _SIGNATURE),
    "dv-passkey-eddsa": ((("signature", "Ed25519"),), _SIGNATURE),
    "dv-oidc-rs256": ((("signature", "RSASSA-PKCS1-v1_5 with SHA-256"),), _SIGNATURE),
    "dv-oidc-ps256": ((("signature", "RSASSA-PSS with SHA-256"),), _SIGNATURE),
    "dv-oidc-es256": ((("signature", "ECDSA P-256 with SHA-256"),), _SIGNATURE),
    "dv-push-message-aes128gcm": ((("kem", "ECDH P-256"), ("aead", "AES-128-GCM")), _PUSH),
    "dv-push-vapid-es256": ((("signature", "ECDSA P-256 with SHA-256"),), _PUSH),
    "dv-call-frame-sframe-gcm-v1": ((("kdf", "HKDF-SHA512"),), _SFRAME),
}


# ----------------------------------------------------------------------------------- the vector cases

# Each vector file's cases, read as one operation: its inputs and the answer, byte strings in hex. A KDF
# takes its input keying material, or its password, as "ikm".
def _ecdh(c):
    return ({"scalar": c["d_iut"], "peer": "04" + c["qcavs_x"] + c["qcavs_y"]},
            {"public": "04" + c["qiut_x"] + c["qiut_y"], "shared": c["ziut"]})


def _hkdf(c):
    return {"ikm": c["ikm"], "salt": c["salt"], "info": c["info"], "length": c["length"]}, {"output": c["okm"]}


def _pbkdf2(c):
    return ({"ikm": c["password"], "salt": c["salt"], "iterations": c["iterations"], "length": c["length"]},
            {"output": c["dk"]})


def _hmac(c):
    return {"key": c["key"], "message": c["data"]}, {"output": c["tag"]}


def _gcm(c):
    sealed = c["ciphertext"] + c["tag"]
    return ({"key": c["key"], "nonce": c["iv"], "plaintext": c["plaintext"], "aad": c["aad"], "sealed": sealed},
            {"sealed": sealed, "opened": c["plaintext"]})


def _key_wrap(c):
    return ({"kek": c["kek"], "key": c["key_data"], "wrapped": c["ciphertext"]},
            {"wrapped": c["ciphertext"], "unwrapped": c["key_data"]})


def _sha(c):
    return {"message": c["message"]}, {"output": c["digest"]}


def _hybrid(c):
    return ({"seed": c["seed"], "kem_output": c["kem_output"]},
            {"public": c["public_key"], "shared": c["shared_secret"]})


READ = {
    ("kem", "ECDH P-384"): _ecdh,
    ("kdf", "HKDF-SHA256"): _hkdf,
    ("kdf", "PBKDF2-HMAC-SHA256"): _pbkdf2,
    ("mac", "HMAC-SHA256"): _hmac,
    ("aead", "AES-256-GCM"): _gcm,
    ("key-wrap", "AES-256 key wrap"): _key_wrap,
    ("hash", "SHA-256"): _sha,
    ("kdf", "HKDF-SHA384"): _hkdf,
    ("mac", "HMAC-SHA384"): _hmac,
    ("hash", "SHA-384"): _sha,
    ("kem", "MLKEM1024-P384"): _hybrid,
}


@dataclass(frozen=True)
class Case:
    vector: str
    id: str
    inputs: dict
    expected: dict


def _cases(files: dict) -> dict:
    """(role, alg) -> its cases, from every file. A file with no reader fails here, not silently."""
    out = {}
    for name, value in sorted(files.items()):
        item = (value["role"], value["alg"])
        read = READ[item]
        out.setdefault(item, []).extend(Case(name, c["id"], *read(c)) for c in value["cases"])
    return out


def test_a_vector_file_this_test_cannot_run_fails_it(files):
    """A file for an algorithm with no reader above is an error here, not a file no provider runs."""
    added = dict(files, **{"hmac-sha512-dummy.json": {"role": "mac", "alg": "HMAC-SHA512", "cases": []}})
    with pytest.raises(KeyError):
        _cases(added)
    assert set(_cases(files)) == set(READ)


def _scalar(hex_value: str) -> bytes:
    return bytes.fromhex(hex_value).rjust(48, b"\x00")


@dataclass(frozen=True)
class FrozenWrap:
    """One frozen version-2 wrap, as a wrap provider seals and opens it."""

    vector: str
    suite: str
    recipient: bytes
    entropy: bytes  # the sender's one-time scalar, then the nonce
    info: bytes
    aad: bytes
    header: bytes
    plaintext: bytes
    point: bytes
    stored: bytes  # the header, the nonce, the ciphertext and the tag, as stored


def _frozen(path, suite, purpose, label, context, plaintext, recipient_hex, inputs, stored_b64, point_b64):
    header = reference._v2_header(purpose)
    return FrozenWrap(
        vector=path.relative_to(FIXTURES).as_posix(), suite=suite, recipient=_scalar(recipient_hex),
        entropy=_scalar(inputs["ephemeral_private_scalar_hex"]) + bytes.fromhex(inputs["nonce_hex"]),
        info=label + b"\x00" + context, aad=header + context, header=header, plaintext=plaintext,
        point=reference.b64d(point_b64), stored=reference.b64d(stored_b64))


def _frozen_wraps() -> dict:
    """Wrap suite -> its frozen wraps."""
    out = []
    for path in sorted((FIXTURES / "direct-wrap-v2").glob("direct-wrap-v2-*.json")):
        v = reference.load_unreleased_vector(path)
        i, e = v["inputs"], v["expected"]
        context = reference._v2_direct_context(i["vault_id"], i["recipient_user_id"], i["dek_epoch"])
        out.append(_frozen(path, "dv-wrap-direct-p384-gcm-v2", 1, reference.V2_INFO_DEK_DIRECT, context,
                           bytes.fromhex(i["dek_hex"]), i["recipient_private_scalar_hex"], i,
                           e["wrapped_dek_b64"], e["ephemeral_public_key_b64"]))
    for path in sorted((FIXTURES / "team-wrap-v2").glob("team-*.json")):
        v = reference.load_unreleased_vector(path)
        i, e = v["inputs"], v["expected"]
        if "team_private_pkcs8_b64" in i:
            context = reference._v2_team_priv_context(i["vault_id"], i["recipient_user_id"])
            out.append(_frozen(path, "dv-wrap-teampriv-p384-gcm-v2", 3, reference.V2_INFO_TEAMPRIV, context,
                               reference.b64d(i["team_private_pkcs8_b64"]), i["recipient_private_scalar_hex"], i,
                               e["wrapped_key_b64"], e["ephemeral_public_key_b64"]))
        else:
            context = reference._v2_team_dek_context(i["vault_id"], i["dek_epoch"])
            out.append(_frozen(path, "dv-wrap-team-p384-gcm-v2", 2, reference.V2_INFO_DEK_TEAM, context,
                               bytes.fromhex(i["dek_hex"]), i["team_private_scalar_hex"], i,
                               e["wrapped_dek_b64"], e["ephemeral_public_key_b64"]))
    # The wraps of notes name their suite in the header; their vectors hold every value on the way.
    path = FIXTURES / "note-v1" / "note-v1.json"
    v = reference.load_unreleased_vector(path)
    scalars = {k["name"]: "".join(k.get("scalar", ())) for k in v["keys"]}
    for case in v["cases"]:
        i, drawn, steps = case["inputs"], case["drawn"], case["wrap_steps"]
        if not scalars[i["recipient_key"]] or case["reader_only"]:
            continue
        header = bytes.fromhex(steps["header"])
        wrap = reference.b64d("".join(i["wrap"]))
        out.append(FrozenWrap(
            vector=path.relative_to(FIXTURES).as_posix(),
            suite=REG.by_id(i["suite"]).name, recipient=_scalar(scalars[i["recipient_key"]]),
            entropy=_scalar("".join(drawn["one_time_scalar"])) + bytes.fromhex(drawn["wrap_nonce"]),
            info=bytes.fromhex("".join(steps["info"])), aad=bytes.fromhex("".join(steps["aad"])), header=header,
            plaintext=bytes.fromhex(drawn["K"]), point=wrap[8:105], stored=header + wrap[105:]))
    grouped = {}
    for wrap in out:
        grouped.setdefault(wrap.suite, []).append(wrap)
    return grouped


FROZEN_WRAPS = _frozen_wraps()


@pytest.fixture(scope="module")
def files() -> dict:
    return vectors.load_all()


# ------------------------------------------------------------------------------- the server's providers

def _families() -> dict:
    """Every provider of the set this build uses, by family: the primary and any shadow alike."""
    return {family: tuple(providers) for family, providers in cp.PROVIDERS._families.items()}


def _claims(family: str, provider) -> frozenset:
    return frozenset(provider.suites() if family in ("kem", "wrap") else provider.algorithms())


def _server_bindings(families: dict, registry):
    """(family, provider, suite, bound, item) for each provider and each suite in use it would be chosen
    for, by the rules ``ProviderSet`` chooses by: ``item`` is what a vector must be for."""
    for family, providers in families.items():
        for p in providers:
            for s in registry.suites:
                if not s.usable:
                    continue
                if family == "kem":
                    key = s if s.kind == "key" else (registry.by_name(s.key_suite) if s.key_suite else None)
                    if key is not None and key.usable and key.name in p.suites():
                        for c in key.components:
                            if c.role == "kem":
                                yield family, p, s, key, ("kem", c.alg)
                elif family == "wrap":
                    if s.body is not None and s.body == p.body and s.name in p.suites():
                        yield family, p, s, s, ("body", s.body)
                else:
                    algs = [c.alg for c in s.components if c.role == family]
                    if len(algs) == 1 and algs[0] in p.algorithms():
                        yield family, p, s, algs[0], (family, algs[0])


def _server_answer(family: str, p, bound, i: dict) -> dict:
    b = bytes.fromhex
    if family == "kem":
        public, secret = p.keygen(bound, seed=b(i["scalar"]))
        output, shared = p.encapsulate(bound, b(i["peer"]), entropy=b(i["scalar"]))
        return {"public": public.hex(), "shared": p.decapsulate(bound, secret, b(i["peer"])).hex(),
                "encapsulated": (output + shared).hex()}
    if family == "kdf":
        return {"output": p.derive(bound, b(i["ikm"]), salt=b(i["salt"]), info=b(i["info"]),
                                   length=i["length"]).hex()}
    if family == "mac":
        return {"output": p.compute(bound, b(i["key"]), b(i["message"])).hex()}
    if family == "aead":
        key, nonce, aad = b(i["key"]), b(i["nonce"]), b(i["aad"])
        return {"sealed": p.seal(bound, key, nonce, b(i["plaintext"]), aad).hex(),
                "opened": p.open(bound, key, nonce, b(i["sealed"]), aad).hex()}
    raise KeyError(f"no way to run a {family} provider on a vector")


def _server_expected(family: str, expected: dict) -> dict:
    if family == "kem":
        return dict(expected, encapsulated=expected["public"] + expected["shared"])
    return expected


def _wrap_answer(p, suite, wrap: FrozenWrap, families: dict, registry) -> dict:
    key = registry.by_name(suite.key_suite)
    kem = next(k for k in families["kem"] if key.name in k.suites())
    public, secret = kem.keygen(key, seed=wrap.recipient)
    body = p.seal(suite, public, wrap.info, wrap.aad, wrap.plaintext, entropy=wrap.entropy)
    size = kem.kem_output_length(key)
    stored_body = wrap.point + wrap.stored[len(wrap.header):]
    return {"point": body[:size].hex(), "stored": (wrap.header + body[size:]).hex(),
            "opened": p.open(suite, secret, wrap.info, wrap.aad, stored_body).hex()}


@dataclass(frozen=True)
class Run:
    """One case of one vector, through one provider bound for one suite (or, in the browser, one use)."""

    side: str
    provider: str
    family: str
    suite: str
    bound: str
    vector: str
    case: str


def _server_grid(families: dict, registry, files: dict, frozen: dict = FROZEN_WRAPS):
    """Run every case of every vector through every provider for every suite it serves.

    Returns (runs, failures, unrun): what ran, what did not give its answer (each named), and the
    bindings that had no vector to run."""
    cases = _cases(files)
    runs, failures, unrun = [], [], []
    for family, p, suite, bound, item in _server_bindings(families, registry):
        if item[0] == "body":
            todo = [(w.vector, w.vector, w,
                     {"point": w.point.hex(), "stored": w.stored.hex(), "opened": w.plaintext.hex()})
                    for w in frozen.get(suite.name, ())]
        else:
            todo = [(c.vector, c.id, c, _server_expected(family, c.expected)) for c in cases.get(item, ())]
        if not todo:
            unrun.append((family, p.name, suite.name, item))
        for vector, case_id, case, expected in todo:
            run = Run("server", p.name, family, suite.name, getattr(bound, "name", bound), vector, case_id)
            runs.append(run)
            try:
                if isinstance(case, FrozenWrap):
                    got = _wrap_answer(p, suite, case, families, registry)
                else:
                    got = _server_answer(family, p, bound, case.inputs)
            except Exception as exc:  # noqa: BLE001 -- a refusal is a wrong answer here
                failures.append(f"{run}: raised {type(exc).__name__}: {exc}")
                continue
            if got != expected:
                failures.append(f"{run}: answered {got}, not {expected}")
    return runs, failures, unrun


def test_every_server_provider_gives_every_answer_for_every_suite_it_serves(files):
    runs, failures, _ = _server_grid(_families(), REG, files)
    assert not failures, "\n".join(failures)
    assert len(runs) > 50


def test_the_server_grid_is_what_the_provider_set_chooses():
    """The bindings above follow the set's own rules: for every suite in use and every family, the set binds
    the providers the grid runs, to the same thing, and refuses where the grid runs nothing."""
    families = _families()
    grid = {}
    for family, p, suite, bound, _ in _server_bindings(families, REG):
        grid.setdefault((family, suite.name), []).append((p, bound))
    choose = {"kem": cp.PROVIDERS.kem_for, "wrap": cp.PROVIDERS.wrap_for, "kdf": cp.PROVIDERS.kdf_for,
              "mac": cp.PROVIDERS.mac_for, "aead": cp.PROVIDERS.aead_for}
    assert set(choose) == set(families)
    for suite in REG.suites:
        if not suite.usable:
            continue
        for family, pick in choose.items():
            try:
                checked = pick(suite)
            except interfaces.UnsupportedSuite:
                assert (family, suite.name) not in grid, (family, suite.name)
                continue
            chosen = [checked.primary] + ([checked.shadow] if checked.shadow is not None else [])
            assert [p for p, _ in grid[(family, suite.name)]] == chosen, (family, suite.name)
            assert all(bound == checked.bound for _, bound in grid[(family, suite.name)]), (family, suite.name)


def test_the_server_grid_runs_every_provider_and_every_claim(files):
    families = _families()
    runs, _, unrun = _server_grid(families, REG, files)
    assert cp.PROVIDERS.dropped == ()
    assert {r.provider for r in runs} == {p.name for providers in families.values() for p in providers}
    frozen = {w.vector for wraps in FROZEN_WRAPS.values() for w in wraps}
    assert len(frozen) == 8
    assert {r.vector for r in runs} == {ECDH, HKDF, HMAC, GCM} | frozen
    # What a provider claims and no vector reaches is a wrap suite owed its frozen wrap, and nothing else.
    reached = {(r.provider, r.bound) for r in runs}
    unreached = {(family, claim) for family, providers in families.items() for p in providers
                 for claim in _claims(family, p) if (p.name, claim) not in reached}
    owed_bodies = {name for name, (missing, _) in OWED.items() if KEM_DEM_BODY in missing}
    assert unreached == {("wrap", name) for name in owed_bodies}
    assert {(family, suite, item) for family, _, suite, item in unrun} == {
        ("wrap", name, KEM_DEM_BODY) for name in owed_bodies}


# ----------------------------------------------------------------------------------- the second lane

def _r(rng: random.Random, n: int) -> str:
    return rng.randbytes(n).hex()


def _random_inputs(alg: str, rng: random.Random) -> list:
    """Inputs at the lengths where a construction changes its path: around the 64-byte block and the
    32-byte output (128 and 48 for SHA-384), empty where both platforms take empty, and longer. An HMAC key is
    never empty: WebCrypto refuses one."""
    if alg == "SHA-256":
        return [{"message": _r(rng, n)} for n in (0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 129, 1000)]
    if alg == "HMAC-SHA256":
        return [{"key": _r(rng, k), "message": _r(rng, m)}
                for k, m in ((1, 0), (4, 28), (31, 64), (32, 65), (33, 1), (63, 300), (64, 55), (65, 56),
                             (100, 64), (128, 1000), (129, 3), (200, 119))]
    if alg == "HKDF-SHA256":
        return [{"ikm": _r(rng, i), "salt": _r(rng, s), "info": _r(rng, f), "length": n}
                for i, s, f, n in ((0, 0, 0, 32), (1, 0, 0, 1), (22, 13, 10, 42), (32, 32, 0, 33), (64, 64, 64, 64),
                                   (65, 65, 100, 100), (80, 80, 80, 82), (200, 1, 255, 255), (16, 100, 5, 8160),
                                   (33, 0, 1, 31), (100, 200, 0, 96))]
    if alg == "PBKDF2-HMAC-SHA256":
        return [{"ikm": _r(rng, p), "salt": _r(rng, s), "iterations": c, "length": n}
                for p, s, c, n in ((1, 0, 1, 32), (6, 4, 1, 64), (8, 8, 2, 32), (32, 16, 3, 33), (64, 16, 10, 1),
                                   (65, 64, 100, 65), (100, 1, 1000, 96), (13, 20, 7, 31))]
    if alg == "SHA-384":
        return [{"message": _r(rng, n)} for n in (0, 1, 111, 112, 119, 127, 128, 129, 239, 240, 256, 1000)]
    if alg == "HMAC-SHA384":
        return [{"key": _r(rng, k), "message": _r(rng, m)}
                for k, m in ((1, 0), (4, 28), (32, 1665), (47, 64), (48, 65), (49, 1), (127, 300), (128, 111),
                             (129, 112), (200, 1000))]
    if alg == "HKDF-SHA384":
        return [{"ikm": _r(rng, i), "salt": _r(rng, s), "info": _r(rng, f), "length": n}
                for i, s, f, n in ((0, 0, 0, 48), (1, 0, 0, 1), (23, 32, 200, 32), (23, 32, 200, 12), (48, 48, 0, 49),
                                   (128, 128, 64, 96), (129, 129, 100, 97), (16, 200, 5, 12240), (100, 0, 1, 47))]
    raise KeyError(alg)


def _rng(alg: str) -> random.Random:
    """A fixed sequence per algorithm, so a failure is the same on every run and every machine."""
    return random.Random(int.from_bytes(hashlib.sha256(b"provider conformance " + alg.encode()).digest()[:8]))


def _lane_inputs(alg: str, i: dict) -> dict:
    out = {name: (bytes.fromhex(v) if isinstance(v, str) else v) for name, v in i.items()}
    if alg == "PBKDF2-HMAC-SHA256":
        out["password"] = out.pop("ikm")
    return out


def _flip(data: bytes, at: int) -> bytes:
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]


def test_the_second_lane_gives_the_published_answers(files):
    cases = _cases(files)
    checked = set()
    for (role, alg), items in cases.items():
        if alg not in lane.ALGORITHMS:
            continue
        assert LANE_FAMILY[alg] == role
        for c in items:
            assert lane.answer(alg, _lane_inputs(alg, c.inputs)).hex() == c.expected["output"], (alg, c.id)
            checked.add(alg)
    assert checked == set(lane.ALGORITHMS)


def test_the_second_lane_agrees_with_the_standard_library_on_random_inputs():
    for i in _random_inputs("HMAC-SHA256", _rng("HMAC-SHA256")):
        x = _lane_inputs("HMAC-SHA256", i)
        assert lane.answer("HMAC-SHA256", x) == hmac.digest(x["key"], x["message"], "sha256")
    for i in _random_inputs("PBKDF2-HMAC-SHA256", _rng("PBKDF2-HMAC-SHA256")):
        x = _lane_inputs("PBKDF2-HMAC-SHA256", i)
        assert lane.answer("PBKDF2-HMAC-SHA256", x) == hashlib.pbkdf2_hmac(
            "sha256", x["password"], x["salt"], x["iterations"], x["length"])
    for i in _random_inputs("SHA-256", _rng("SHA-256")):
        x = _lane_inputs("SHA-256", i)
        assert lane.answer("SHA-256", x) == hashlib.sha256(x["message"]).digest()
    for i in _random_inputs("HMAC-SHA384", _rng("HMAC-SHA384")):
        x = _lane_inputs("HMAC-SHA384", i)
        assert lane.answer("HMAC-SHA384", x) == hmac.digest(x["key"], x["message"], "sha384")


def test_the_second_lane_tells_a_wrong_answer_from_a_right_one():
    """The lane is a check only if it can fail: each right answer agrees, and the same answer with a bit
    flipped, cut short, made longer, or given for other inputs does not."""
    for alg in lane.ALGORITHMS:
        rng = _rng(alg)
        for i in _random_inputs(alg, rng):
            x = _lane_inputs(alg, i)
            right = lane.answer(alg, x)
            assert lane.agrees(alg, x, right), alg
            assert not lane.agrees(alg, x, _flip(right, rng.randrange(len(right)))), alg
            assert not lane.agrees(alg, x, right[:-1]), alg
            assert not lane.agrees(alg, x, right + b"\x00"), alg
            assert not lane.agrees(alg, x, right.hex()), alg
            name = next(n for n, v in x.items() if isinstance(v, bytes))
            other = dict(x, **{name: _flip(x[name], 0) if x[name] else b"\x00"})
            assert not lane.agrees(alg, other, right), (alg, name)


def test_the_second_lane_takes_only_the_inputs_its_algorithm_takes():
    with pytest.raises(KeyError):
        lane.answer("HMAC-SHA512", {"key": b"k", "message": b""})
    with pytest.raises(ValueError):
        lane.answer("HMAC-SHA256", {"key": b"k", "message": b"", "salt": b""})
    with pytest.raises(ValueError):
        lane.answer("HKDF-SHA256", {"ikm": b"k", "salt": b"", "info": b""})
    with pytest.raises(ValueError):
        lane.answer("HKDF-SHA256", {"ikm": b"k", "salt": b"", "info": b"", "length": 8161})
    with pytest.raises(ValueError):
        lane.answer("HKDF-SHA384", {"ikm": b"k", "salt": b"", "info": b"", "length": 12241})


def _server_lane(families: dict):
    """Each server provider that implements an algorithm the lane computes, on the random inputs."""
    runs, failures = [], []
    for family, providers in families.items():
        if family in ("kem", "wrap"):
            continue
        for p in providers:
            for alg in sorted(p.algorithms() & set(lane.ALGORITHMS)):
                runs.append((p.name, alg))
                for i in _random_inputs(alg, _rng(alg)):
                    try:
                        output = bytes.fromhex(_server_answer(family, p, alg, i)["output"])
                    except Exception as exc:  # noqa: BLE001
                        failures.append(f"{p.name} {alg} {i}: raised {type(exc).__name__}: {exc}")
                        continue
                    if not lane.agrees(alg, _lane_inputs(alg, i), output):
                        failures.append(f"{p.name} {alg} {i}: answered {output.hex()}")
    return runs, failures


def test_every_server_provider_agrees_with_the_second_lane_on_random_inputs():
    runs, failures = _server_lane(_families())
    assert not failures, "\n".join(failures)
    assert runs == [("pyca-hkdf", "HKDF-SHA256"), ("pyca-hmac", "HMAC-SHA256")]


# ------------------------------------------------- a provider that answers wrongly fails the grid above

def _wrong_once(method, when):
    """``method`` with its answer changed for the call ``when`` picks out, and the same everywhere else."""
    def changed(self, *args, **kwargs):
        out = method(self, *args, **kwargs)
        if not when(*args, **kwargs):
            return out
        if isinstance(out, tuple):
            return (out[0], _flip(out[1], 0))
        return _flip(out, len(out) - 1)
    return changed


_ECDH_PEER = bytes.fromhex(_ecdh(json.loads((vectors.KAT_DIR / ECDH).read_text())["cases"][0])[0]["peer"])
# The one direct wrap whose sealing inputs no other frozen wrap shares (the upper-case identifiers are the
# baseline's, once read).
_DIRECT = next(w for w in FROZEN_WRAPS["dv-wrap-direct-p384-gcm-v2"] if w.vector.endswith("high-epoch.json"))

WRONG_ONCE = {
    "kem": (PycaKem, "decapsulate", lambda suite, secret, output: output == _ECDH_PEER, ECDH),
    "kdf": (PycaKdf, "derive", lambda alg, ikm, **k: ikm == bytes([0x0B]) * 22, HKDF),
    "mac": (PycaMac, "compute", lambda alg, key, message: key == b"Jefe", HMAC),
    "aead": (PycaAead, "seal", lambda alg, key, nonce, plaintext, aad: key == bytes(32), GCM),
    "wrap": (KemDemWrap, "seal", lambda suite, public, info, aad, plaintext, **k: info == _DIRECT.info,
             _DIRECT.vector),
}


@pytest.mark.parametrize("family", sorted(WRONG_ONCE))
def test_a_server_provider_that_answers_one_case_wrongly_fails_the_grid(files, monkeypatch, family):
    """Changed after the set is built, so only this grid can see it: every run of that case, and no other,
    fails."""
    cls, method, when, vector = WRONG_ONCE[family]
    monkeypatch.setattr(cls, method, _wrong_once(getattr(cls, method), when))
    runs, failures, _ = _server_grid(_families(), REG, files)
    # Each change picks out the first case of its file: a file with more cases has those runs pass.
    first = files[vector]["cases"][0]["id"] if vector in files else None
    expected = [r for r in runs if r.family == family and r.vector == vector and first in (None, r.case)]
    assert expected
    assert len(failures) == len(expected), "\n".join(failures)
    assert all(str(r) in f for r, f in zip(expected, failures))


def test_the_second_lane_catches_a_provider_the_published_answers_miss(files, monkeypatch):
    """An HMAC that uses only the first 32 bytes of its key gives the published answer, whose key is four
    bytes; the random keys are longer, and the lane sees it."""
    compute = PycaMac.compute
    monkeypatch.setattr(PycaMac, "compute", lambda self, alg, key, message: compute(self, alg, key[:32], message))
    _, failures, _ = _server_grid(_families(), REG, files)
    assert not failures
    _, failures = _server_lane(_families())
    assert failures and all(f.startswith("pyca-hmac HMAC-SHA256") for f in failures)


# ------------------------------------------------------------------------------ the browser's providers

def _harness(tmp_path: Path, operations: list) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser's providers cannot be skipped into passing"
    path = tmp_path / f"operations-{len(operations)}.json"
    path.write_text(json.dumps({"operations": operations}), encoding="utf-8")
    completed = subprocess.run([node, str(HARNESS), str(path)], capture_output=True, text=True, encoding="utf-8",
                               timeout=300, cwd=ROOT, check=False)
    assert completed.returncode == 0, completed.stderr[-4000:]
    return json.loads(completed.stdout)


def _browser_binding(entry: dict, family: str):
    """What a use binds a family to, and the item a vector must be for: by the registry and the use's
    unlisted algorithms, as the module resolves it; None where the use resolves nothing for the family."""
    suite = REG.by_name(entry["suite"])
    if family in KEM_FAMILY.values():
        key = suite if suite.kind == "key" else (REG.by_name(suite.key_suite) if suite.key_suite else None)
        if key is None or not key.usable:
            return None
        algs = [c.alg for c in key.components if c.role == "kem"]
        return (key.name, ("kem", algs[0])) if KEM_FAMILY[algs[0]] == family else None
    algs = [c.alg for c in suite.components if c.role == family]
    if len(algs) == 1 and algs[0].startswith(NAMED_ELSEWHERE):
        return None
    if len(algs) == 1:
        return algs[0], (family, algs[0])
    if not algs and family in entry.get("unlisted", {}):
        return entry["unlisted"][family], (family, entry["unlisted"][family])
    return None


def _browser_provider(providers: dict, family: str, bound: str) -> str:
    """The name of the one provider of a family that claims an algorithm or a key suite."""
    (name,) = [p["name"] for p in providers.values() if p["family"] == family and bound in p["claims"]]
    return name


def _browser_inputs(item: tuple, inputs: dict) -> dict:
    if item[0] == "kem" and item[1] in PKCS8_WITHOUT_PUBLIC:
        return {"pkcs8": PKCS8_WITHOUT_PUBLIC[item[1]] + inputs["scalar"], "peer": inputs["peer"]}
    return inputs


READ_ONLY = "CRYPTO_UNAVAILABLE @ provider.readOnly"


# A use whose suite the registry still reserves binds nothing, whatever its code could do.
RESERVED = "CRYPTO_UNAVAILABLE @ provider.reserved"


def _read_only(name: str) -> bool:
    """The browser writes nothing under this suite: a sealing or a wrapping under it is refused."""
    return REG.by_name(name).status in READ_ONLY_STATUSES


def _browser_plan(table: dict, providers: dict, files: dict):
    """The operations to run, and what each must give: every case for every use and family it serves, then
    the random inputs for each algorithm the lane computes, once per family that claims it."""
    cases = _cases(files)
    operations, expectations, unrun = [], [], []
    for use, entry in table.items():
        for family in BROWSER_FAMILIES:
            binding = _browser_binding(entry, family)
            if binding is None:
                continue
            bound, item = binding
            if not cases.get(item):
                unrun.append((use, family, item))
            for c in cases.get(item, ()):
                operations.append({"use": use, "family": family, "inputs": _browser_inputs(item, c.inputs)})
                run = Run("browser", _browser_provider(providers, family, bound), family, entry["suite"], bound,
                          c.vector, c.id)
                if not REG.by_name(entry["suite"]).usable:
                    expectations.append({"run": run, "use": use, "bound": None, "refused": RESERVED})
                    continue
                expected = dict(c.expected)
                if _read_only(entry["suite"]):
                    # The reading half gives the file's answer; the writing half is refused.
                    expected.update({name: READ_ONLY for name in ("sealed", "wrapped") if name in expected})
                expectations.append({"run": run, "use": use, "bound": bound, "expected": expected})
    for provider in providers.values():
        family = provider["family"]
        for alg in provider["claims"]:
            if alg not in lane.ALGORITHMS:
                continue
            use = next(u for u, e in table.items() if REG.by_name(e["suite"]).usable
                       and (_browser_binding(e, family) or (None,))[0] == alg)
            for n, i in enumerate(_random_inputs(alg, _rng(alg))):
                operations.append({"use": use, "family": family, "inputs": i})
                run = Run("browser", provider["name"], family, table[use]["suite"], alg, "random", str(n))
                expectations.append({"run": run, "use": use, "bound": alg, "lane": (alg, _lane_inputs(alg, i))})
    return operations, expectations, unrun


def _browser_failures(expectations: list, results: list) -> list:
    failures = []
    if len(results) != len(expectations):
        failures.append(f"{len(expectations)} operations, {len(results)} results")
    for e, r in zip(expectations, results):
        where = f"{e['run']} (use {e['use']})"
        if r.get("bound") != e["bound"]:
            failures.append(f"{where}: bound to {r.get('bound')}, not {e['bound']}")
        elif "refused" in e:
            if r != {"bound": None, "refused": e["refused"]}:
                failures.append(f"{where}: {r}, not refused with {e['refused']}")
        elif "refused" in r:
            failures.append(f"{where}: refused, {r['refused']}")
        elif "lane" in e:
            alg, inputs = e["lane"]
            if not lane.agrees(alg, inputs, bytes.fromhex(r["answer"]["output"])):
                failures.append(f"{where}: answered {r['answer']}, which the second lane does not give")
        elif r["answer"] != e["expected"]:
            failures.append(f"{where}: answered {r['answer']}, not {e['expected']}")
    return failures


@pytest.fixture(scope="module")
def browser(tmp_path_factory, files) -> dict:
    tmp_path = tmp_path_factory.mktemp("conformance")
    described = _harness(tmp_path, [])
    assert described["results"] == []
    operations, expectations, unrun = _browser_plan(described["table"], described["providers"], files)
    seen = _harness(tmp_path, operations)
    assert seen["table"] == described["table"] and seen["providers"] == described["providers"]
    return {"table": seen["table"], "providers": seen["providers"], "operations": operations,
            "expectations": expectations, "results": seen["results"], "unrun": unrun}


def test_every_browser_provider_gives_every_answer_for_every_use_it_serves(browser):
    failures = _browser_failures(browser["expectations"], browser["results"])
    assert not failures, "\n".join(failures)
    assert browser["unrun"] == []


def test_the_browser_grid_runs_every_family_every_use_every_claim_and_every_file(browser, files):
    published = [e for e in browser["expectations"] if "lane" not in e]
    assert {e["run"].family for e in published} == set(BROWSER_FAMILIES)
    assert {e["use"] for e in published} == set(browser["table"])
    assert {e["run"].vector for e in published} == set(files) == {
        ECDH, HKDF, HMAC, GCM, KEY_WRAP, PBKDF2, SHA256, HKDF384, HMAC384, SHA384, HYBRID}
    assert {p["family"] for p in browser["providers"].values()} == set(BROWSER_FAMILIES)
    assert {e["run"].provider for e in published} == {p["name"] for p in browser["providers"].values()}
    for provider in browser["providers"].values():
        bound = {e["bound"] for e in published if e["run"].provider == provider["name"] and "refused" not in e}
        assert set(provider["claims"]) == bound, (provider["name"], provider["claims"], bound)


def test_every_browser_provider_agrees_with_the_second_lane_on_random_inputs(browser):
    random_runs = [e for e in browser["expectations"] if "lane" in e]
    assert {(e["run"].family, e["bound"]) for e in random_runs} == {
        ("kdf", "HKDF-SHA256"), ("kdf", "PBKDF2-HMAC-SHA256"), ("mac", "HMAC-SHA256"), ("hash", "SHA-256"),
        ("kdf", "HKDF-SHA384"), ("mac", "HMAC-SHA384"), ("hash", "SHA-384")}
    assert len(random_runs) == sum(len(_random_inputs(alg, _rng(alg))) for alg in lane.ALGORITHMS)
    # The comparison itself is the test above; here, that it saw every random answer.
    results = browser["results"][len(browser["expectations"]) - len(random_runs):]
    assert all("answer" in r for r in results)


def test_a_wrong_refused_or_misbound_browser_answer_fails_the_comparison(browser):
    """The comparison of the browser's answers is a check only if it can fail: one changed answer, one
    random answer the lane does not give, one refusal, one other binding and one result short each fail,
    and only where they were made."""
    expectations, results = browser["expectations"], browser["results"]
    assert _browser_failures(expectations, results) == []
    published = next(n for n, e in enumerate(expectations) if "lane" not in e and e["run"].vector == HMAC)
    drawn = next(n for n, e in enumerate(expectations) if "lane" in e and e["bound"] == "HKDF-SHA256")
    for n, change in ((published, lambda r: r["answer"].update(output=_flip(bytes.fromhex(
                          r["answer"]["output"]), 0).hex())),
                      (drawn, lambda r: r["answer"].update(output=_flip(bytes.fromhex(
                          r["answer"]["output"]), 0).hex())),
                      (published, lambda r: (r.pop("answer"), r.update(refused="CRYPTO_UNAVAILABLE @ x"))),
                      (published, lambda r: r.update(bound="HMAC-SHA384"))):
        changed = copy.deepcopy(results)
        change(changed[n])
        failures = _browser_failures(expectations, changed)
        assert len(failures) == 1 and str(expectations[n]["run"]) in failures[0], failures
    assert _browser_failures(expectations, results[:-1]) == [
        f"{len(expectations)} operations, {len(expectations) - 1} results"]


# ------------------------------------------------------------------------------------- the owed list

def _owed(registry, files: dict, wrap_providers, table: dict, frozen: dict = FROZEN_WRAPS) -> dict:
    """Suite -> what it lacks a vector for: each component, each algorithm a browser use runs for it
    unlisted, and the body of a wrap a wrap provider seals with no frozen wrap kept."""
    have = {(value["role"], value["alg"]) for value in files.values()}
    unlisted = {}
    for entry in table.values():
        for role, alg in entry.get("unlisted", {}).items():
            unlisted.setdefault(entry["suite"], []).append((role, alg))
    out = {}
    for s in registry.suites:
        if not s.usable:
            continue
        items = [(c.role, c.alg) for c in s.components if not c.alg.startswith(NAMED_ELSEWHERE)]
        items += unlisted.get(s.name, [])
        missing = [item for item in dict.fromkeys(items) if item not in have]
        sealed = any(p.body == s.body and s.name in p.suites() for p in wrap_providers)
        if s.body is not None and sealed and not frozen.get(s.name):
            missing.append(("body", s.body))
        if missing:
            out[s.name] = tuple(missing)
    return out


def _owed_problems(owed: dict) -> list:
    listed = {name: missing for name, (missing, _) in OWED.items()}
    problems = [f"{name} has no vector for {', '.join(' '.join(m) for m in missing)}: add one, or list it in OWED "
                "with the reason" for name, missing in sorted(owed.items()) if listed.get(name) != missing]
    problems += [f"{name} is in OWED but lacks nothing: take it off" for name in sorted(set(listed) - set(owed))]
    return problems


def test_every_suite_in_use_has_its_vectors_or_is_owed_with_a_reason(files, browser):
    owed = _owed(REG, files, _families()["wrap"], browser["table"])
    assert _owed_problems(owed) == []
    for name, (missing, reason) in OWED.items():
        assert REG.by_name(name).usable, name
        assert missing and len(reason) > 40, name


def test_a_component_named_elsewhere_skips_no_vector(files):
    """The grids and the owed list pass over a component that names no algorithm. That must not become a way to
    leave an algorithm without vectors: only the version-2 envelope's key derivation is one, and every suite of
    the kind it names that is in use has a vector for each of its components."""
    named = [(s.name, c.role, c.alg) for s in REG.suites for c in s.components if c.alg.startswith(NAMED_ELSEWHERE)]
    assert named == [("dv-envelope-v2", "kdf", "named by an envelope-kdf suite")]
    have = {(value["role"], value["alg"]) for value in files.values()}
    in_use = [s for s in REG.of_kind("envelope-kdf") if s.usable]
    assert in_use and all((c.role, c.alg) in have for s in in_use for c in s.components), in_use


def _registry_with(*suites):
    data = json.loads(crypto_suites.DEFAULT_PATH.read_text(encoding="utf-8"))
    data["suites"] = sorted(data["suites"] + [copy.deepcopy(s) for s in suites], key=lambda s: int(s["id"], 16))
    return crypto_suites.parse_registry(data)


# The made-up keyed hashes take the last two ids of their range, which the real ones, numbered from its start, do
# not reach (a real suite given the id a made-up one had broke this test).
DUMMY_MAC = {
    "id": "0x09fe", "name": "dv-mac-dummy-v9", "kind": "keyed-hash", "status": "allowed",
    "summary": "A keyed hash no build has, added only by a test.",
    "components": [{"role": "mac", "alg": "HMAC-SHA224"}], "source": ["app/core/security.py"],
}
DUMMY_KEYED = dict(DUMMY_MAC, id="0x09ff", name="dv-mac-dummy-hkdf-v9",
                   components=[{"role": "kdf", "alg": "HKDF-SHA256"}, {"role": "mac", "alg": "HMAC-SHA256"}])
DUMMY_WRAP = {
    "id": "0x0205", "name": "dv-wrap-direct-dummy-v9", "kind": "wrap-direct", "status": "allowed",
    "summary": "A direct wrap no build has, added only by a test.", "key_suite": "dv-key-p384", "body": "kem-dem",
    "components": [{"role": "kem", "alg": "ECDH P-384"}, {"role": "kdf", "alg": "HKDF-SHA256"},
                   {"role": "aead", "alg": "AES-256-GCM"}],
    "params": {"hkdf_salt": "dummy-salt-v9", "hkdf_info": "dummy-direct-v9"}, "source": ["app/core/crypto_suites.py"],
}


def _families_over(registry) -> dict:
    kem, kdf, aead = PycaKem(), PycaKdf(), PycaAead()
    return {"kem": (kem,), "wrap": (KemDemWrap(kem, kdf, aead, registry),), "kdf": (kdf,), "mac": (PycaMac(),),
            "aead": (aead,)}


def test_a_new_suite_without_a_vector_fails_until_it_is_owed(files, browser):
    """A suite of an algorithm no file has, and a wrap a provider seals with no frozen wrap, each fail
    until listed; listed with what they lack, they pass."""
    registry = _registry_with(DUMMY_MAC, DUMMY_WRAP)
    families = _families_over(registry)
    assert DUMMY_WRAP["name"] in families["wrap"][0].suites()
    owed = _owed(registry, files, families["wrap"], browser["table"])
    assert owed[DUMMY_MAC["name"]] == (("mac", "HMAC-SHA224"),)
    assert owed[DUMMY_WRAP["name"]] == (KEM_DEM_BODY,)
    problems = _owed_problems(owed)
    assert len(problems) == 2 and all("add one, or list it in OWED" in p for p in problems)
    assert DUMMY_MAC["name"] in problems[0] + problems[1] and DUMMY_WRAP["name"] in problems[0] + problems[1]
    _, _, unrun = _server_grid(families, registry, files)
    assert ("wrap", families["wrap"][0].name, DUMMY_WRAP["name"], KEM_DEM_BODY) in unrun


def test_a_listed_suite_that_lacks_nothing_must_come_off_the_list(files, browser):
    owed = _owed(REG, files, _families()["wrap"], browser["table"])
    owed.pop("dv-totp-sha1")
    assert _owed_problems(owed) == ["dv-totp-sha1 is in OWED but lacks nothing: take it off"]


def test_a_new_suite_whose_algorithms_have_vectors_is_run_with_no_change_here(files, browser):
    registry = _registry_with(DUMMY_KEYED)
    families = _families_over(registry)
    assert DUMMY_KEYED["name"] not in _owed(registry, files, families["wrap"], browser["table"])
    runs, failures, _ = _server_grid(families, registry, files)
    assert not failures, "\n".join(failures)
    assert {(r.provider, r.vector) for r in runs if r.suite == DUMMY_KEYED["name"]} == {
        ("pyca-hkdf", HKDF), ("pyca-hmac", HMAC)}
