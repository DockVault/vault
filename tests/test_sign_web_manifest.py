"""The release signs its list of web files (.github/scripts/sign_web_manifest.py) as the browser extension reads it:
ECDSA P-384 with SHA-384 over the list's exact bytes, r||s in base64, under the SHA-256 of the key's SPKI. It refuses,
before anything is published, a key that is missing, of another curve, or not one the extension trusts. Each test
makes a throwaway key with openssl; no private key is kept in the repository. The signature is checked with an
independent implementation (cryptography), not with the signer's own code.
"""
import base64
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "sign_web_manifest.py"
_spec = importlib.util.spec_from_file_location("sign_web_manifest", SCRIPT)
signer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(signer)

if shutil.which("openssl") is None:
    pytest.skip("the signer runs openssl, which this machine does not have", allow_module_level=True)

LIST = b'{\n  "format": "dockvault-verify/1",\n  "version": "0.39.0"\n}\n'


def _key(curve="P-384"):
    pem = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{curve}"],
                         capture_output=True, check=True).stdout.decode("ascii")
    private = serialization.load_pem_private_key(pem.encode(), password=None)
    spki = private.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)
    return pem, private, {"keyid": hashlib.sha256(spki).hexdigest(), "spki": base64.b64encode(spki).decode(),
                          "note": "TEST KEY"}


@pytest.fixture
def listed(tmp_path):
    path = tmp_path / "dockvault-v0.39.0-webfiles.json"
    path.write_bytes(LIST)
    return path


def _verify(private, entry, data=LIST):
    raw = base64.b64decode(entry["sig"])
    assert len(raw) == 96
    der = encode_dss_signature(int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big"))
    private.public_key().verify(der, data, ec.ECDSA(hashes.SHA384()))


def test_the_signature_is_the_extensions_format_and_verifies_independently(listed):
    pem, private, trusted = _key()
    entry = signer.sign(listed, pem, {trusted["keyid"]})
    assert set(entry) == {"alg", "keyid", "sig"} and entry["alg"] == "ES384"
    assert entry["keyid"] == trusted["keyid"]
    _verify(private, entry)
    with pytest.raises(Exception):
        _verify(private, entry, LIST.replace(b"0.39.0", b"0.39.1"))       # over the exact bytes


def test_a_release_without_the_key_refuses_and_says_it_never_publishes_unsigned(listed):
    with pytest.raises(signer.Refused, match=r"WEB_FILES_SIGNING_KEY\) is not set: a release never publishes an "
                                             r"unsigned list"):
        signer.sign(listed, "  \n", {"x"})


def test_a_key_of_another_curve_is_refused(listed):
    pem, _private, trusted = _key("P-256")
    with pytest.raises(signer.Refused, match="not an ECDSA P-384 key"):
        signer.sign(listed, pem, {trusted["keyid"]})


def test_any_key_the_extension_trusts_signs_so_a_list_signed_by_b_alone_verifies(listed):
    """Throwaway keys stand in for A and B (never the real ones): with both trusted, a list signed by B alone is signed
    under B's id and verifies against B's public key, as the extension verifies it."""
    _pem_a, _private_a, trusted_a = _key()
    pem_b, private_b, trusted_b = _key()
    entry = signer.sign(listed, pem_b, {trusted_a["keyid"], trusted_b["keyid"]})
    assert entry["keyid"] == trusted_b["keyid"] != trusted_a["keyid"]
    _verify(private_b, entry)


def test_a_key_the_extension_does_not_trust_is_refused(listed):
    pem, _private, trusted = _key()
    with pytest.raises(signer.Refused, match=f"the signing key {trusted['keyid']} is not one the extension trusts"):
        signer.sign(listed, pem, {"0" * 64})


def test_the_trusted_keys_are_checked_against_their_spki(tmp_path):
    _pem, _private, trusted = _key()
    good = tmp_path / "keys.json"
    good.write_text(json.dumps([trusted]), encoding="utf-8")
    assert signer.trusted_ids(good) == {trusted["keyid"]}
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps([dict(trusted, keyid="f" * 64)]), encoding="utf-8")
    with pytest.raises(signer.Refused, match="does not match its SPKI"):
        signer.trusted_ids(bad)
    with pytest.raises(signer.Refused, match="not a list of keys"):
        (tmp_path / "obj.json").write_text("{}", encoding="utf-8")
        signer.trusted_ids(tmp_path / "obj.json")


@pytest.mark.parametrize("r, s", [(1, 2), (2 ** 383 + 5, 7), (2 ** 384 - 1, 2 ** 384 - 1)])
def test_a_der_signature_becomes_r_and_s_of_48_bytes_each(r, s):
    raw = signer.der_to_p1363(encode_dss_signature(r, s))
    assert raw == r.to_bytes(48, "big") + s.to_bytes(48, "big")


def test_the_command_writes_the_signature_file_or_nothing(listed, tmp_path):
    pem, private, trusted = _key()
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps([trusted]), encoding="utf-8")
    out = tmp_path / "list.sig"
    run = [sys.executable, str(SCRIPT), str(listed), "--output", str(out), "--trusted", str(keys)]
    done = subprocess.run(run, env={**os.environ, "WEB_FILES_SIGNING_KEY": pem}, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    entry = json.loads(out.read_text(encoding="ascii"))
    _verify(private, entry)
    out.unlink()
    env = {k: v for k, v in os.environ.items() if k != "WEB_FILES_SIGNING_KEY"}
    done = subprocess.run(run, env=env, capture_output=True, text=True)
    assert done.returncode == 1 and "::error::the signing key (WEB_FILES_SIGNING_KEY) is not set" in done.stdout
    assert not out.exists()


# Release key A: kept in the release workflow's environment (web-files-signing, release tags only), it signs every
# release's list. Backup key B: kept offline by the maintainer, used only to replace or revoke key A.
KEY_A = "1434e9b470fd5c16b851721e78a05174aa2b19d16f63c5bb2cc6ed716353ab4a"
KEY_B = "5f6363c39100024b7317c85588c36ac73d80a764d0eaaf1bf36868f5c6996c33"


def test_the_shipped_trusted_keys_are_release_key_a_then_backup_key_b_each_a_p384_key():
    """The keys the extension trusts, the same list its build carries: release key A, then backup key B, each id the
    hash of its SPKI, each an ECDSA P-384 key."""
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    keys = json.loads((ROOT / "security" / "web-files-keys.json").read_text(encoding="utf-8"))
    assert isinstance(keys, list) and 1 <= len(keys) <= 2
    assert signer.trusted_ids(ROOT / "security" / "web-files-keys.json") == {k["keyid"] for k in keys}
    assert [k["keyid"] for k in keys] == [KEY_A, KEY_B]
    for key in keys:
        public = load_der_public_key(base64.b64decode(key["spki"]))
        assert isinstance(public, ec.EllipticCurvePublicKey) and public.curve.name == "secp384r1", key["keyid"]
        assert key["note"].strip(), key["keyid"]
