"""What the server's own proof code writes and accepts, as data, so that a rewrite can be held to it.

Three modules hold the server's side of the proofs of possession: ``app/services/ecc_pop.py``
(registering a key), ``app/services/ecc_update_pop.py`` (replacing the private-key envelope) and
``app/services/zk_key_proof.py`` (changing a zero-knowledge vault's keys). Each makes a one-time
challenge, derives a MAC key from an ECDH exchange and checks a MAC.

``capture()`` runs every public answer of those modules over fixed inputs: the challenge they write
(with the key generator and the nonce source held to fixed values), the points and transcripts they
compute, the MACs they expect, and which proofs and which keys they accept or refuse, and how. The
file ``tests/fixtures/crypto/server-proof-outputs/server-proof-outputs.json`` holds what the modules
answered when it was captured; ``tests/test_server_proof_outputs.py`` runs ``capture()`` again and
requires the same answers, byte for byte.

A refusal is recorded as the first of ``MalformedProof``, ``ValueError``, ``TypeError`` and
``Exception`` the exception is an instance of, and, when a raise statement of the module itself raised
it, its message. A message the cryptography library wrote is not recorded: nothing shows it.

Regenerate the file only for a change that is meant to change what the server writes or accepts:
``python tests/server_proof_outputs.py --write``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import sys
import traceback
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "server-proof-outputs"
FIXTURE = FIXTURE_DIR / "server-proof-outputs.json"

SCHEMA = "dockvault-crypto-vector-v1"
NOTICE = "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT"
MODULES = ("app/services/ecc_pop.py", "app/services/ecc_update_pop.py", "app/services/zk_key_proof.py")

# Public test scalars. None of them is a key any deployment holds.
SERVER_SCALAR = 0x5EC0_17E0_57A7_1C
CLIENT_SCALAR = 0xC1_1E47_0001
OTHER_SCALAR = 0xC1_1E47_0002
CURRENT_SCALAR = 0xC0_77E4_7003
NEW_SCALAR = 0x4E_3004
NONCE = bytes(range(32))
CHALLENGE_ID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
USER_ID = "9b2c1d5e-7a34-4c81-9f2b-1a2b3c4d5e6f"
OTHER_USER_ID = "11111111-2222-4333-8444-555555555555"
VAULT_ID = "0a1b2c3d-4e5f-4061-8273-8495a6b7c8d9"
ENVELOPE = '{"version":1,"ciphertext":"é"}'
BODY = b'{"from_version":3,"to_version":4}'


def _p384(scalar: int) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(scalar, ec.SECP384R1())


def _private_pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode("ascii")


def _public_pem(public_key) -> str:
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def _der_length(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _sequence(body: bytes) -> bytes:
    return b"\x30" + _der_length(len(body)) + body


def _bit_string(body: bytes) -> bytes:
    return b"\x03" + _der_length(len(body) + 1) + b"\x00" + body


def _pem_of(der: bytes) -> str:
    text = base64.b64encode(der).decode("ascii")
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


_EC_PUBLIC_KEY = b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"
_SECP384R1 = b"\x06\x05\x2b\x81\x04\x00\x22"


def public_keys() -> dict:
    """The public keys, good and bad, every module is asked about, by a name that says what each is."""
    client = _p384(CLIENT_SCALAR).public_key()
    pem = _public_pem(client)
    compressed = client.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    return {
        "p384": pem,
        "p384-crlf": pem.replace("\n", "\r\n"),
        "p384-space-around": "  \n" + pem + "\n  ",
        "p384-text-before": "a comment line\n" + pem,
        "p384-compressed-point": _pem_of(_sequence(_sequence(_EC_PUBLIC_KEY + _SECP384R1) + _bit_string(compressed))),
        "p384-other-key": _public_pem(_p384(OTHER_SCALAR).public_key()),
        "p256": _public_pem(ec.derive_private_key(CLIENT_SCALAR, ec.SECP256R1()).public_key()),
        "secp256k1": _public_pem(ec.derive_private_key(CLIENT_SCALAR, ec.SECP256K1()).public_key()),
        "p521": _public_pem(ec.derive_private_key(CLIENT_SCALAR, ec.SECP521R1()).public_key()),
        "x25519": _public_pem(x25519.X25519PrivateKey.from_private_bytes(bytes(range(32))).public_key()),
        "unknown-algorithm": _pem_of(_sequence(_sequence(b"\x06\x03\x2a\x03\x04") + _bit_string(b"\x01\x02"))),
        "unknown-curve": _pem_of(_sequence(_sequence(_EC_PUBLIC_KEY + b"\x06\x03\x2a\x03\x04")
                                           + _bit_string(b"\x04\x01"))),
        "not-a-pem": "not a pem",
        "empty": "",
        "non-ascii": pem.replace("PUBLIC KEY", "PUBLIC KÉY"),
        "truncated": pem[:80] + "\n-----END PUBLIC KEY-----\n",
    }


def _client_mac(client_scalar: int, server_public_pem: str, salt: bytes, info: bytes, message: bytes) -> bytes:
    """The MAC as the browser computes it: ECDH from the client's side, then HKDF and HMAC."""
    server_public = serialization.load_pem_public_key(server_public_pem.encode("ascii"))
    shared = _p384(client_scalar).exchange(ec.ECDH(), server_public)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(shared)
    return hmac.new(key, message, hashlib.sha256).digest()


def _outcome(call) -> dict:
    """``{"ok": value}``, or the refusal: its class, and its message if the module raised it."""
    from app.services.zk_key_proof import MalformedProof
    try:
        value = call()
    except Exception as exc:  # noqa: BLE001 -- recording how a call refuses is the point
        for name, cls in (("MalformedProof", MalformedProof), ("ValueError", ValueError),
                          ("TypeError", TypeError), ("Exception", Exception)):
            if isinstance(exc, cls):
                break
        # The library's checks run in compiled code, which has no frame of its own: a refusal the module
        # wrote is one whose last frame is a raise statement in the module.
        frames = traceback.extract_tb(exc.__traceback__)
        last = frames[-1] if frames else None
        raised_here = (last is not None and Path(last.filename).resolve().as_posix().endswith(MODULES)
                       and (last.line or "").lstrip().startswith("raise"))
        return {"raises": name, "message": str(exc) if raised_here else None}
    if isinstance(value, (bytes, bytearray)):
        return {"ok": bytes(value).hex()}
    return {"ok": value}


@contextlib.contextmanager
def _fixed_randomness(scalar: int, nonce: bytes):
    """Hold the key generator and the nonce source to fixed values for one ``generate_challenge``."""
    with mock.patch.object(ec, "generate_private_key", lambda curve, *a, **k: ec.derive_private_key(scalar, curve)), \
            mock.patch.object(os, "urandom", lambda n: nonce[:n]):
        yield


def _challenge(module) -> dict:
    with _fixed_randomness(SERVER_SCALAR, NONCE):
        private_pem, public_pem, nonce_b64 = module.generate_challenge()
    return {"server_private_pem": private_pem, "server_public_pem": public_pem, "nonce_b64": nonce_b64}


def _registration() -> dict:
    from app.services import ecc_pop
    out = {"challenge": _challenge(ecc_pop)}
    server = _private_pem(_p384(SERVER_SCALAR))
    server_public = _public_pem(_p384(SERVER_SCALAR).public_key())
    nonce_b64 = base64.b64encode(NONCE).decode("ascii")
    keys = public_keys()
    out["mac"] = {name: _outcome(lambda pem=pem: ecc_pop._mac(server, pem, nonce_b64)) for name, pem in keys.items()}
    good = _client_mac(CLIENT_SCALAR, server_public, b"dv-ecc-pop-v1", b"registration-pop",
                       NONCE + keys["p384"].encode("ascii"))
    good_b64 = base64.b64encode(good).decode("ascii")
    out["client_mac_b64"] = good_b64
    verify = {}
    for name, pem in keys.items():
        mac = base64.b64encode(_client_mac(CLIENT_SCALAR, server_public, b"dv-ecc-pop-v1", b"registration-pop",
                                           NONCE + pem.encode("utf-8"))).decode("ascii")
        verify["key-" + name] = _outcome(lambda pem=pem, mac=mac: ecc_pop.verify_pop(server, pem, nonce_b64, mac))
    flipped = base64.b64encode(bytes([good[0] ^ 1]) + good[1:]).decode("ascii")
    verify["mac-flipped"] = _outcome(lambda: ecc_pop.verify_pop(server, keys["p384"], nonce_b64, flipped))
    verify["mac-not-base64"] = _outcome(lambda: ecc_pop.verify_pop(server, keys["p384"], nonce_b64, "not base64!!"))
    verify["mac-short"] = _outcome(lambda: ecc_pop.verify_pop(server, keys["p384"], nonce_b64, good_b64[:20]))
    verify["nonce-other"] = _outcome(lambda: ecc_pop.verify_pop(
        server, keys["p384"], base64.b64encode(bytes(32)).decode("ascii"), good_b64))
    verify["nonce-not-base64"] = _outcome(lambda: ecc_pop.verify_pop(server, keys["p384"], "#", good_b64))
    verify["server-key-other"] = _outcome(lambda: ecc_pop.verify_pop(
        _private_pem(_p384(OTHER_SCALAR)), keys["p384"], nonce_b64, good_b64))
    verify["server-key-not-a-pem"] = _outcome(lambda: ecc_pop.verify_pop("nope", keys["p384"], nonce_b64, good_b64))
    verify["proof-by-another-key"] = _outcome(lambda: ecc_pop.verify_pop(server, keys["p384-other-key"], nonce_b64,
                                                                         good_b64))
    out["verify"] = verify
    return out


def _key_update() -> dict:
    from app.services import ecc_update_pop as pop
    out = {"challenge": _challenge(pop)}
    server = _private_pem(_p384(SERVER_SCALAR))
    server_public = _public_pem(_p384(SERVER_SCALAR).public_key())
    nonce_b64 = base64.b64encode(NONCE).decode("ascii")
    keys = public_keys()
    out["public_point"] = {name: _outcome(lambda pem=pem: pop.public_point(pem)) for name, pem in keys.items()}
    out["transcript"] = {name: _outcome(lambda pem=pem: pop.transcript(CHALLENGE_ID, nonce_b64, USER_ID, pem, ENVELOPE))
                         for name, pem in keys.items()}
    out["transcript_upper_ids"] = _outcome(lambda: pop.transcript(CHALLENGE_ID.upper(), nonce_b64, USER_ID.upper(),
                                                                  keys["p384"], ENVELOPE))
    out["expected_mac"] = {name: _outcome(lambda pem=pem: pop.expected_mac(server, pem, CHALLENGE_ID, nonce_b64,
                                                                           USER_ID, ENVELOPE))
                           for name, pem in keys.items()}
    digest = pop.transcript(CHALLENGE_ID, nonce_b64, USER_ID, keys["p384"], ENVELOPE)
    good = _client_mac(CLIENT_SCALAR, server_public, b"dv-ecc-update-pop-v1", b"private-key-update-pop", digest)
    good_b64 = base64.b64encode(good).decode("ascii")
    out["client_mac_b64"] = good_b64

    def verify(**over):
        args = dict(server_priv_pem=server, public_key_pem=keys["p384"], challenge_id=CHALLENGE_ID,
                    nonce_b64=nonce_b64, user_id=USER_ID, envelope=ENVELOPE, mac_b64=good_b64)
        args.update(over)
        return _outcome(lambda: pop.verify_pop(**args))

    out["verify"] = {
        "good": verify(),
        "user-other": verify(user_id=OTHER_USER_ID),
        "challenge-other": verify(challenge_id="00000000-0000-4000-8000-000000000000"),
        "envelope-other": verify(envelope=ENVELOPE + " "),
        "nonce-other": verify(nonce_b64=base64.b64encode(b"\x01" * 32).decode("ascii")),
        "mac-not-base64": verify(mac_b64="not base64!!"),
        "mac-zero": verify(mac_b64=base64.b64encode(bytes(32)).decode("ascii")),
        "mac-flipped": verify(mac_b64=base64.b64encode(bytes([good[0] ^ 1]) + good[1:]).decode("ascii")),
        "server-key-other": verify(server_priv_pem=_private_pem(_p384(OTHER_SCALAR))),
        "server-key-not-a-pem": verify(server_priv_pem="nope"),
    }
    for name, pem in keys.items():
        if name != "p384":
            out["verify"]["key-" + name] = verify(public_key_pem=pem)
    return out


def _key_change() -> dict:
    from app.services import zk_key_proof as kp
    out = {"challenge": _challenge(kp)}
    server = _private_pem(_p384(SERVER_SCALAR))
    server_public = _public_pem(_p384(SERVER_SCALAR).public_key())
    nonce_b64 = base64.b64encode(NONCE).decode("ascii")
    keys = public_keys()
    odd = {"none": None, "number": 7, "too-long": "-----BEGIN PUBLIC KEY-----\n" + "A" * 4100}
    out["public_point"] = {name: _outcome(lambda pem=pem: kp.public_point(pem))
                           for name, pem in list(keys.items()) + list(odd.items())}
    out["point_sha256"] = {name: _outcome(lambda pem=pem: kp.point_sha256(pem))
                           for name, pem in list(keys.items()) + [("none", None)]}
    current = _public_pem(_p384(CURRENT_SCALAR).public_key())
    new = _public_pem(_p384(NEW_SCALAR).public_key())
    transcripts = {}
    for op in sorted(kp.OPS):
        for mode in sorted(kp.MODES):
            transcripts[f"{op}-{mode}"] = _outcome(lambda op=op, mode=mode: kp.transcript(
                op=op, challenge_id=CHALLENGE_ID, nonce_b64=nonce_b64, user_id=USER_ID, vault_id=VAULT_ID,
                mode=mode, dek_epoch=3, team_epoch=2, identity_public_key=keys["p384"],
                current_public_key=None if op in kp.OPS_WITHOUT_CURRENT_KEY else current,
                new_public_key=new, body=BODY))
    transcripts["identity-key-p256"] = _outcome(lambda: kp.transcript(
        op="rekey", challenge_id=CHALLENGE_ID, nonce_b64=nonce_b64, user_id=USER_ID, vault_id=VAULT_ID,
        mode="direct", dek_epoch=3, team_epoch=2, identity_public_key=keys["p256"], current_public_key=current,
        new_public_key=None, body=BODY))
    out["transcript"] = transcripts
    digest = kp.transcript(op="rekey", challenge_id=CHALLENGE_ID, nonce_b64=nonce_b64, user_id=USER_ID,
                           vault_id=VAULT_ID, mode="direct", dek_epoch=3, team_epoch=2,
                           identity_public_key=keys["p384"], current_public_key=current, new_public_key=new,
                           body=BODY)
    out["digest"] = digest.hex()
    expected = {}
    for role in kp.ROLES + ("unknown-role",):
        for name, pem in keys.items():
            expected[f"{role}-{name}"] = _outcome(lambda role=role, pem=pem: kp.expected_mac(role, server, pem,
                                                                                            digest))
    expected["server-key-not-a-pem"] = _outcome(lambda: kp.expected_mac("identity", "nope", keys["p384"], digest))
    out["expected_mac"] = expected
    clients = {"identity": CLIENT_SCALAR, "current-key": CURRENT_SCALAR, "new-key": NEW_SCALAR}
    pems = {"identity": keys["p384"], "current-key": current, "new-key": new}
    verify = {}
    for role, scalar in clients.items():
        mac = _client_mac(scalar, server_public, b"dv-zk-key-proof-v1", role.encode("ascii"), digest)
        out.setdefault("client_mac_b64", {})[role] = base64.b64encode(mac).decode("ascii")
        verify[role + "-good"] = _outcome(lambda role=role, mac=mac: kp.verify_role(role, server, pems[role], digest,
                                                                                   mac))
        for other in kp.ROLES:
            if other != role:
                verify[f"{role}-as-{other}"] = _outcome(lambda other=other, role=role, mac=mac: kp.verify_role(
                    other, server, pems[role], digest, mac))
        verify[role + "-flipped"] = _outcome(lambda role=role, mac=mac: kp.verify_role(
            role, server, pems[role], digest, bytes([mac[0] ^ 1]) + mac[1:]))
        verify[role + "-other-digest"] = _outcome(lambda role=role, mac=mac: kp.verify_role(
            role, server, pems[role], bytes(32), mac))
    mac = _client_mac(CLIENT_SCALAR, server_public, b"dv-zk-key-proof-v1", b"identity", digest)
    verify["missing-mac"] = _outcome(lambda: kp.verify_role("identity", server, keys["p384"], digest, None))
    verify["empty-mac"] = _outcome(lambda: kp.verify_role("identity", server, keys["p384"], digest, b""))
    verify["missing-key"] = _outcome(lambda: kp.verify_role("identity", server, None, digest, mac))
    verify["server-key-other"] = _outcome(lambda: kp.verify_role(
        "identity", _private_pem(_p384(OTHER_SCALAR)), keys["p384"], digest, mac))
    verify["server-key-not-a-pem"] = _outcome(lambda: kp.verify_role("identity", "nope", keys["p384"], digest, mac))
    for name, pem in keys.items():
        verify["key-" + name] = _outcome(lambda pem=pem: kp.verify_role("identity", server, pem, digest, mac))
    out["verify_role"] = verify
    return out


def capture() -> dict:
    """Every answer the three modules give over the fixed inputs, as plain data."""
    return {
        "registration": _registration(),
        "key_update": _key_update(),
        "key_change": _key_change(),
    }


def document(commit: str) -> dict:
    return {
        "schema": SCHEMA,
        "test_only": True,
        "notice": NOTICE,
        "format": "server-side proof outputs",
        "description": (
            "What the server's proof modules wrote and accepted when this file was captured, over fixed public "
            "test inputs: the challenges they make, the points, transcripts and MACs they compute, and how each "
            "accepts or refuses a proof or a key. Captured by tests/server_proof_outputs.py from the commit "
            "named here, before that code was changed; tests/test_server_proof_outputs.py holds the code to it."),
        "captured_from": {"commit": commit, "modules": list(MODULES), "script": "tests/server_proof_outputs.py"},
        "outputs": capture(),
    }


def _write() -> None:
    import subprocess
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True,
                            check=True).stdout.strip()
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
    text = json.dumps(document(commit), indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    FIXTURE.write_bytes(text.encode("ascii"))
    manifest = {
        "schema": "dockvault-crypto-manifest-v1",
        "test_only": True,
        "notice": NOTICE,
        "format": "server-side proof outputs",
        "vectors": [{"path": FIXTURE.name, "sha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest()}],
    }
    (FIXTURE_DIR / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode("ascii"))


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    if sys.argv[1:] != ["--write"]:
        sys.exit("usage: python tests/server_proof_outputs.py --write")
    _write()
