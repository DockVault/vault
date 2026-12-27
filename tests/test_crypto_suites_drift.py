"""The suite registry, its two readers and the code it describes must say the same thing.

docs/crypto-suites.json is one file with three readings: the Python reader's, the browser reader's
(from the copy inside static/js/crypto_suites.js), and the code's own, in the labels and constants it
writes. Each test here fails on a different way for them to drift apart:

  * the browser's copy is not the file, byte for byte;
  * the two readers build different views, or a view that is not the file;
  * a label key_wrap_algorithms knows is not in the registry, or is there under another kind;
  * a label, salt or info string the registry records is not in the source that writes it;
  * an id, a name, a kind or a label that has shipped changes or disappears;
  * a suite in use comes to have another key type, other components, other params (a whole number
    among them) or another body, or goes back to reserved;
  * a reserved entry comes to name other algorithms;
  * the two readers rank the wrap levels differently, or a shipped level moves or changes its suites;
  * a number a release gave out stands for something else than in that release, read from the release's own tag: the
    pins below are changed along with the file, by whoever joins two lines that gave out the same number.

The last four are what "never reused, never changes meaning" means in practice: PINNED below lists every
entry, IN_USE the key type, components and params of every suite in use, BODIES how each wrap in use to a
key is sealed, and RESERVED_ALGS the algorithms of every reserved one. Adding a suite adds a line there;
changing a line there is a change of meaning, and it shows.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _js_source import strip_comments
from app.core import crypto_suites, key_wrap_algorithms

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_FILE = ROOT / "docs" / "crypto-suites.json"
SCRIPT = ROOT / "static" / "js" / "crypto_suites.js"
HARNESS = Path(__file__).parent / "js" / "crypto_suites.js"
BEGIN = "// @@ begin docs/crypto-suites.json\n"
END = "// @@ end docs/crypto-suites.json\n"

# Every entry that has shipped: id -> (name, kind, label). Never edit a line; add one per new suite.
PINNED = {
    "0x0101": ("dv-key-p384", "key", "SECP384R1"),
    "0x0102": ("dv-key-mlkem1024-p384-cg", "key", None),
    "0x0103": ("dv-key-mlkem768-x25519", "key", None),
    "0x0104": ("dv-key-pure-mlkem768", "key", None),
    "0x0105": ("dv-key-pure-mlkem1024", "key", None),
    "0x0106": ("dv-key-hqc-family", "key", None),
    "0x0200": ("dv-wrap-direct-none-label", "wrap-direct", "NO-V2-WRAP-DIRECT"),
    "0x0201": ("dv-wrap-direct-default-label", "wrap-direct", "ECDH-AES-256-GCM"),
    "0x0202": ("dv-wrap-direct-p384-aeskw-v1", "wrap-direct", "ECDH-P384-AES-KW"),
    "0x0203": ("dv-wrap-direct-p384-gcm-v2", "wrap-direct", "ECDH-P384-AES-GCM-DIRECT-V2"),
    "0x0204": ("dv-wrap-direct-mlkem1024-p384-v3", "wrap-direct", None),
    "0x0211": ("dv-wrap-team-p384-aeskw-v1", "wrap-team", None),
    "0x0212": ("dv-wrap-team-p384-gcm-v2", "wrap-team", None),
    "0x0213": ("dv-wrap-team-mlkem1024-p384-v3", "wrap-team", None),
    "0x0220": ("dv-wrap-teampriv-none-label", "wrap-teampriv", "NO-V2-WRAP-TEAMPRIV"),
    "0x0221": ("dv-wrap-teampriv-p384-gcm-v1", "wrap-teampriv", "ECDH-P384-AES-GCM-TEAMPRIV"),
    "0x0222": ("dv-wrap-teampriv-p384-gcm-v2", "wrap-teampriv", "ECDH-P384-AES-GCM-TEAMPRIV-V2"),
    "0x0223": ("dv-wrap-teampriv-mlkem1024-p384-v3", "wrap-teampriv", None),
    "0x0230": ("dv-wrap-index-none-label", "wrap-index", "NO-V2-WRAP-NAMEIDX"),
    "0x0231": ("dv-wrap-index-p384-gcm-v2", "wrap-index", "ECDH-P384-AES-GCM-NAMEIDX-V2"),
    "0x0232": ("dv-wrap-index-mlkem1024-p384-v3", "wrap-index", None),
    "0x0241": ("dv-wrap-linktoken-p384-gcm-v2", "wrap-linktoken", None),
    "0x0242": ("dv-wrap-linktoken-mlkem1024-p384-v3", "wrap-linktoken", None),
    "0x0251": ("dv-wrap-proofkey-gcm-v2", "wrap-proofkey", None),
    "0x0261": ("dv-wrap-note-p384-gcm-v4", "wrap-note", None),
    "0x0262": ("dv-wrap-note-mlkem1024-p384-v4", "wrap-note", None),
    "0x0271": ("dv-wrap-notelink-p384-gcm-v4", "wrap-notelink", None),
    "0x0272": ("dv-wrap-notelink-mlkem1024-p384-v4", "wrap-notelink", None),
    "0x02c1": ("dv-wrap-notecopy-p384-gcm-v4", "wrap-notecopy", None),
    "0x0281": ("dv-wrap-event-p384-gcm-v4", "wrap-event", None),
    "0x0291": ("dv-wrap-answer-p384-gcm-v4", "wrap-answer", None),
    "0x02a1": ("dv-wrap-book-p384-gcm-v4", "wrap-book", None),
    "0x02b1": ("dv-wrap-roster-p384-gcm-v4", "wrap-roster", None),
    "0x0301": ("dv-content-zk-gcm-legacy", "content-zk", None),
    "0x0302": ("dv-content-zk-gcm-v2", "content-zk", None),
    "0x0311": ("dv-content-server-fernet-stream", "content-server", None),
    "0x0312": ("dv-content-server-gcm-0x10", "content-server", None),
    "0x0313": ("dv-content-server-gcm-0x20", "content-server", None),
    "0x0314": ("dv-content-server-gcm-sha384", "content-server", None),
    "0x0321": ("dv-content-staging-gcm-v1", "content-staging", None),
    "0x02d1": ("dv-call-half-mlkem1024-p384-v1", "call-half", None),
    "0x02d2": ("dv-call-secret-sha384-gcm-v1", "call-secret", None),
    "0x0331": ("dv-push-message-aes128gcm", "push-message", None),
    "0x0341": ("dv-call-frame-sframe-gcm-v1", "call-frame", None),
    "0x0401": ("dv-name-zk-gcm-v1", "name-zk", "zk1:"),
    "0x0402": ("dv-name-zk-gcm-v2", "name-zk", "zk2:"),
    "0x0411": ("dv-name-index-zk-dek-v1", "name-index-zk", None),
    "0x0412": ("dv-name-index-zk-idxkey-v1", "name-index-zk", None),
    "0x0413": ("dv-name-index-zk-sha384-v2", "name-index-zk", None),
    "0x0501": ("dv-envelope-legacy", "envelope", None),
    "0x0502": ("dv-envelope-v1", "envelope", None),
    "0x0503": ("dv-envelope-v2", "envelope", None),
    "0x0511": ("dv-envkdf-pbkdf2-sha256", "envelope-kdf", "PBKDF2-SHA256"),
    "0x0512": ("dv-envkdf-pbkdf2-sha512", "envelope-kdf", None),
    "0x0513": ("dv-envkdf-argon2id", "envelope-kdf", None),
    "0x0601": ("dv-pwhash-argon2id-v19", "password-hash", "$argon2id$v=19$"),
    "0x0602": ("dv-pwhash-pbkdf2-sha512", "password-hash", None),
    "0x0701": ("dv-proof-key-change-v1", "proof", None),
    "0x0702": ("dv-proof-registration-v1", "proof", None),
    "0x0703": ("dv-proof-key-update-v1", "proof", None),
    "0x0704": ("dv-proof-key-change-kem-v2", "proof", None),
    "0x0705": ("dv-proof-registration-hybrid-v1", "proof", None),
    "0x0711": ("dv-keycheck-dek-v1", "key-check", None),
    "0x0712": ("dv-keycheck-lineage-v1", "key-check", None),
    "0x0721": ("dv-fingerprint-p384-sha256", "fingerprint", None),
    "0x0722": ("dv-fingerprint-p384-raw-sha256", "fingerprint", None),
    "0x0723": ("dv-fingerprint-sha384", "fingerprint", None),
    "0x0724": ("dv-call-check-sha384-v1", "call-check", None),
    "0x0731": ("dv-pkce-s256", "pkce", "S256"),
    "0x0801": ("dv-seal-name-server-v1", "field-seal", None),
    "0x0802": ("dv-seal-note-v1", "field-seal", "nenc1:"),
    "0x0803": ("dv-seal-case-v1", "field-seal", "cenc1:"),
    "0x0804": ("dv-seal-erased-name-v1", "field-seal", "en1:"),
    "0x0805": ("dv-seal-upload-marker-v1", "field-seal", None),
    "0x0806": ("dv-seal-chat-v1", "field-seal", "chenc1:"),
    "0x0807": ("dv-seal-item-key-v1", "field-seal", "ikey1:"),
    "0x0811": ("dv-sealed-secret-fernet", "sealed-secret", None),
    "0x0812": ("dv-sealed-secret-aes256gcm-v1", "sealed-secret", "dvss1:"),
    "0x0821": ("dv-vault-key-seal-password-v1", "vault-key-seal", "password"),
    "0x0822": ("dv-vault-key-seal-master-v1", "vault-key-seal", "master_key"),
    "0x0823": ("dv-vault-key-seal-password-v2", "vault-key-seal", None),
    "0x0824": ("dv-vault-key-seal-master-v2", "vault-key-seal", None),
    "0x0831": ("dv-config-seal-pbkdf2-fernet", "config-seal", None),
    "0x0901": ("dv-mac-name-index-server-v1", "keyed-hash", None),
    "0x0902": ("dv-mac-upload-marker-lock-v1", "keyed-hash", None),
    "0x0903": ("dv-mac-content-etag-v1", "keyed-hash", None),
    "0x0904": ("dv-mac-signin-name-v1", "keyed-hash", None),
    "0x0905": ("dv-mac-audit-fingerprint-v1", "keyed-hash", "fp1:"),
    "0x0906": ("dv-mac-code-pepper-v1", "keyed-hash", None),
    "0x0907": ("dv-mac-unlock-receipt-v1", "keyed-hash", None),
    "0x0908": ("dv-mac-push-call-tag-v1", "keyed-hash", None),
    "0x0909": ("dv-mac-vault-receipt-v1", "keyed-hash", None),
    "0x0911": ("dv-digest-content-sha256", "digest", None),
    "0x0912": ("dv-digest-token-sha256", "digest", None),
    "0x0913": ("dv-digest-vault-password-sha256", "digest", None),
    "0x0914": ("dv-digest-export-sha256", "digest", None),
    "0x0915": ("dv-digest-erase-subject-v1", "digest", None),
    "0x0a01": ("dv-jwt-hs256", "session-token", "HS256"),
    "0x0a02": ("dv-jwt-hs384", "session-token", "HS384"),
    "0x0a03": ("dv-jwt-hs512", "session-token", "HS512"),
    "0x0a11": ("dv-totp-sha1", "otp", None),
    "0x0b01": ("dv-audit-chain-v1", "audit-chain", None),
    "0x0b02": ("dv-audit-chain-v2", "audit-chain", None),
    "0x0b11": ("dv-resume-frame-mac-v1", "resume-mac", None),
    "0x0c01": ("dv-sig-ecdsa-p384-sha384", "signature", None),
    "0x0c02": ("dv-sig-mldsa65", "signature", None),
    "0x0c03": ("dv-sig-mldsa87", "signature", None),
    "0x0c04": ("dv-sig-composite-mldsa65-ecdsa-p384", "signature", None),
    "0x0c05": ("dv-sig-slhdsa-family", "signature", None),
    "0x0c06": ("dv-sig-fndsa-family", "signature", None),
    "0x0c11": ("dv-passkey-es256", "passkey-signature", None),
    "0x0c12": ("dv-passkey-rs256", "passkey-signature", None),
    "0x0c13": ("dv-passkey-eddsa", "passkey-signature", None),
    "0x0c21": ("dv-oidc-rs256", "oidc-signature", None),
    "0x0c22": ("dv-oidc-ps256", "oidc-signature", None),
    "0x0c23": ("dv-oidc-es256", "oidc-signature", None),
    "0x0c31": ("dv-push-vapid-es256", "push-signature", None),
}

# Every reserved entry: id -> the algorithms of its components, in order. A reserved entry holds its name for a
# design whose algorithms are chosen; the suite that implements it keeps them, and other algorithms are another
# entry. Add a line per reserved entry; never edit one.
RESERVED_ALGS = {
    "0x0102": ("MLKEM1024-P384",),
    "0x0103": ("ML-KEM-768 with X25519",),
    "0x0104": ("ML-KEM-768",),
    "0x0105": ("ML-KEM-1024",),
    "0x0106": ("HQC",),
    "0x0204": ("MLKEM1024-P384", "HKDF-SHA384", "AES-256-GCM"),
    "0x0213": ("MLKEM1024-P384", "HKDF-SHA384", "AES-256-GCM"),
    "0x0223": ("MLKEM1024-P384", "HKDF-SHA384", "AES-256-GCM"),
    "0x0232": ("MLKEM1024-P384", "HKDF-SHA384", "AES-256-GCM"),
    "0x0242": ("MLKEM1024-P384", "HKDF-SHA384", "AES-256-GCM"),
    "0x0281": ("ECDH P-384", "HKDF-SHA384", "AES-256-GCM"),
    "0x0291": ("ECDH P-384", "HKDF-SHA384", "AES-256-GCM"),
    "0x02a1": ("ECDH P-384", "HKDF-SHA384", "AES-256-GCM"),
    "0x02b1": ("ECDH P-384", "HKDF-SHA384", "AES-256-GCM"),
    "0x0314": ("HKDF-SHA384", "AES-256-GCM"),
    "0x0413": ("HKDF-SHA384", "HMAC-SHA384"),
    "0x0503": ("named by an envelope-kdf suite", "AES-256-GCM"),
    "0x0512": ("PBKDF2-HMAC-SHA512",),
    "0x0513": ("Argon2id",),
    "0x0602": ("PBKDF2-HMAC-SHA512",),
    "0x0704": ("MLKEM1024-P384", "HKDF-SHA384", "HMAC-SHA384"),
    "0x0705": ("MLKEM1024-P384", "HKDF-SHA384", "AES-256-GCM", "HMAC-SHA384"),
    "0x0723": ("SHA-384",),
    "0x0812": ("AES-256-GCM",),
    "0x0823": ("PBKDF2-HMAC-SHA512", "AES-256-GCM"),
    "0x0824": ("AES-256-GCM",),
    "0x0b02": ("SHA-384", "HMAC-SHA384", "HKDF-SHA384"),
    "0x0c01": ("ECDSA P-384 with SHA-384",),
    "0x0c02": ("ML-DSA-65",),
    "0x0c03": ("ML-DSA-87",),
    "0x0c04": ("ML-DSA-65 with ECDSA P-384",),
    "0x0c05": ("SLH-DSA",),
    "0x0c06": ("FN-DSA",),
}

# Every suite in use: id -> (its key type, the role and algorithm of each of its components in order, its params).
# What a stored object or a message of a suite in use means is fixed when the suite ships: another salt, info
# string, length, iteration count, algorithm or key type is another entry, or that object reads as something it
# is not. A string param could already not leave the source that writes it, but it could move to another string
# the same source also writes, and a whole number was not held at all. A component's spec and the summary are
# references and prose, and may be made more exact. Add a line when a suite comes into use; never edit one.
IN_USE = {
    "0x0101": (None, (("kem", "ECDH P-384"),), {"curve": "P-384"}),
    "0x0102": (None, (("kem", "MLKEM1024-P384"),),
               {"curve": "P-384", "seed_length": 32, "public_key_length": 1665}),
    "0x0200": (None, (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")), {}),
    "0x0201": ("dv-key-p384", (("kem", "ECDH P-384"),), {}),
    "0x0202": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("key-wrap", "AES-256 key wrap")),
               {"hkdf_info": "vault-key-wrapping", "length": 40}),
    "0x0203": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"version": 2, "purpose": 1, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-dek-direct-v2", "length": 68}),
    "0x0204": ("dv-key-mlkem1024-p384-cg", (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 3, "purpose": 1, "info_label": "dv-w3-direct", "length": 1721}),
    "0x0211": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("key-wrap", "AES-256 key wrap")),
               {"hkdf_info": "vault-key-wrapping", "length": 40}),
    "0x0212": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"version": 2, "purpose": 2, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-dek-team-v2", "length": 68}),
    "0x0213": ("dv-key-mlkem1024-p384-cg", (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 3, "purpose": 2, "info_label": "dv-w3-teamdek", "length": 1721}),
    "0x0220": (None, (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")), {}),
    "0x0221": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"hkdf_info": "team-privkey-wrapping-v1"}),
    "0x0222": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"version": 2, "purpose": 3, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-teampriv-v2"}),
    "0x0223": ("dv-key-mlkem1024-p384-cg", (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 3, "purpose": 3, "info_label": "dv-w3-teampriv", "min_length": 1926, "max_length": 8192}),
    "0x0230": (None, (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")), {}),
    "0x0231": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"version": 2, "purpose": 5, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-name-index-key-v2", "length": 68}),
    "0x0232": ("dv-key-mlkem1024-p384-cg", (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 3, "purpose": 5, "info_label": "dv-w3-index", "length": 1721}),
    "0x0241": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"version": 2, "purpose": 6, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-link-token-v2"}),
    "0x0242": ("dv-key-mlkem1024-p384-cg", (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 3, "purpose": 6, "info_label": "dv-w3-link", "min_length": 1690, "max_length": 8192}),
    "0x0251": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"version": 2, "purpose": 7, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-key-proof-key-v2"}),
    "0x0261": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 4, "purpose": 8, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-note-key-v4", "length": 165}),
    "0x0262": ("dv-key-mlkem1024-p384-cg", (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 4, "purpose": 8, "info_label": "dv-w4-note", "length": 1721,
                "psk_id": "dv-w4-self", "psk_info": "dockvault-zk-self-psk-v4"}),
    "0x0271": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 4, "purpose": 9, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-note-link-key-v4", "length": 165}),
    "0x0272": ("dv-key-mlkem1024-p384-cg", (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 4, "purpose": 9, "info_label": "dv-w4-link", "length": 1721,
                "psk_id": "dv-w4-self", "psk_info": "dockvault-zk-self-psk-v4"}),
    "0x02c1": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 4, "purpose": 15, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-note-copy-key-v4", "length": 165}),
    "0x0281": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 4, "purpose": 10, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-event-key-v4", "length": 165}),
    "0x0291": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 4, "purpose": 11, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-answer-key-v4", "length": 165}),
    "0x02a1": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 4, "purpose": 12, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-book-key-v4", "length": 165}),
    "0x02b1": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")),
               {"version": 4, "purpose": 17, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-roster-key-v4", "length": 165}),
    "0x0301": (None, (("aead", "AES-256-GCM"),), {}),
    "0x0302": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"version": 2, "purpose": 4, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01",
                "hkdf_info": "dockvault-zk-content-v2", "header_length": 28}),
    "0x0311": (None, (("aead", "Fernet (AES-128-CBC with HMAC-SHA256)"),), {}),
    "0x0312": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"magic": "DockVault", "version": 16, "root_salt": "dockvault-gcm-chunk-stream-key-v1",
                "root_info": "at-rest-content", "subkey_salt": "dockvault-gcm-chunk-subkey-v1",
                "aad_domain": "dockvault-chunk-aad-v1"}),
    "0x0313": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"magic": "DockVault", "version": 32, "root_salt": "dockvault-gcm-chunk-stream-key-v1",
                "root_info": "at-rest-content", "subkey_salt": "dockvault-gcm-chunk-subkey-v1",
                "aad_domain": "dockvault-chunk-aad-v2", "terminal_domain": "dockvault-terminal-aad-v2"}),
    "0x0321": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"magic": "DVUPLD1\x00", "hkdf_salt": "dockvault-upload-stage-v1",
                "aad_prefix": "dockvault-upload-stage:"}),
    "0x0401": (None, (("aead", "AES-256-GCM"),), {"aad_prefix": "dv-zk-name-v1|"}),
    "0x0402": (None, (("aead", "AES-256-GCM"),), {"aad_prefix": "dv-zk-name-v2|"}),
    "0x0411": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")), {"hkdf_salt": "dv-zk-name-bi-v1"}),
    "0x0412": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")), {"hkdf_salt": "dv-zk-name-bi-idxkey-v1"}),
    "0x0501": (None, (("kdf", "PBKDF2-HMAC-SHA256"), ("aead", "AES-256-GCM")), {"iterations": 600000}),
    "0x0502": (None, (("kdf", "PBKDF2-HMAC-SHA256"), ("aead", "AES-256-GCM")),
               {"version": 1, "aad_label": "dockvault-private-key-envelope-v1", "cipher": "AES-256-GCM"}),
    "0x0503": (None, (("kdf", "named by an envelope-kdf suite"), ("aead", "AES-256-GCM")),
               {"version": 2, "reader_floor": 600000, "reader_ceiling": 10000000}),
    "0x0511": (None, (("kdf", "PBKDF2-HMAC-SHA256"),), {"iterations": 600000}),
    "0x0601": (None, (("password-hash", "Argon2id"),),
               {"time_cost": 3, "memory_cost": 65536, "parallelism": 4, "hash_len": 32, "salt_len": 16}),
    "0x0701": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256"),
                               ("hash", "SHA-256")),
               {"hkdf_salt": "dv-zk-key-proof-v1", "transcript_label": "dockvault-zk-key-proof-v1"}),
    "0x0702": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")),
               {"hkdf_salt": "dv-ecc-pop-v1", "hkdf_info": "registration-pop"}),
    "0x0703": ("dv-key-p384", (("kem", "ECDH P-384"), ("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256"),
                               ("hash", "SHA-256")),
               {"hkdf_salt": "dv-ecc-update-pop-v1", "hkdf_info": "private-key-update-pop",
                "transcript_label": "dockvault-private-key-update-pop-v1"}),
    "0x0705": ("dv-key-mlkem1024-p384-cg", (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"),
                                            ("aead", "AES-256-GCM"), ("mac", "HMAC-SHA384")),
               {"info_label": "dv-w3-pop", "challenge_length": 32}),
    "0x0711": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")),
               {"hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "label": "dockvault-zk-dek-check-v1"}),
    "0x0712": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")),
               {"hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "label": "dockvault-zk-key-lineage-v1"}),
    "0x0721": ("dv-key-p384", (("hash", "SHA-256"),), {}),
    "0x0722": ("dv-key-p384", (("hash", "SHA-256"),), {}),
    "0x0723": (None, (("hash", "SHA-384"),), {"shown_bytes": 20}),
    "0x0724": (None, (("hash", "SHA-384"),),
               {"people_label": "dv-call-people v1", "promise_label": "dv-call-check v1",
                "code_label": "dv-call-code v1", "digits": 8}),
    "0x0731": (None, (("hash", "SHA-256"),), {}),
    "0x0801": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"root_salt": "dockvault-name-enc-key-v1", "root_info": "filename-mime",
                "object_salt": "dockvault-name-obj-v1", "aad_prefix": "dockvault-field:"}),
    "0x0802": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"root_salt": "dockvault-note-enc-key-v1", "root_info": "note-title-body",
                "object_salt": "dockvault-note-obj-v1", "aad_prefix": "dockvault-note-field:"}),
    "0x0803": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"root_salt": "dockvault-case-enc-key-v1", "root_info": "compliance-case-text",
                "object_salt": "dockvault-case-obj-v1", "aad_prefix": "dockvault-case-field:"}),
    "0x0804": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"hkdf_salt": "dockvault-erase-name-v1", "hkdf_info": "erase-name",
                "aad_label": "dvaudit-erase-name-v1\x00"}),
    "0x0805": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"hkdf_salt": "dockvault-upload-marker-v1", "aad_prefix": "dockvault-upload-marker-aad:"}),
    "0x0806": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"root_salt": "dockvault-chat-enc-key-v1", "root_info": "chat-text",
                "object_salt": "dockvault-chat-obj-v1", "aad_prefix": "dockvault-chat-field:"}),
    "0x0807": (None, (("kdf", "HKDF-SHA256"), ("aead", "AES-256-GCM")),
               {"root_salt": "dockvault-item-key-enc-key-v1", "root_info": "item-key",
                "object_salt": "dockvault-item-key-obj-v1", "aad_prefix": "dockvault-item-key:"}),
    "0x0811": (None, (("aead", "Fernet (AES-128-CBC with HMAC-SHA256)"),), {}),
    "0x0812": (None, (("aead", "AES-256-GCM"),),
               {"kdf": "HKDF-SHA256", "hkdf_salt": "dockvault-sealed-secret-v1",
                "hkdf_info_prefix": "dockvault-sealed-secret-key:", "max_plaintext_bytes": 65536}),
    "0x0821": (None, (("kdf", "PBKDF2-HMAC-SHA256"), ("aead", "Fernet (AES-128-CBC with HMAC-SHA256)")),
               {"iterations": 600000}),
    "0x0822": (None, (("aead", "Fernet (AES-128-CBC with HMAC-SHA256)"),), {}),
    "0x0831": (None, (("kdf", "PBKDF2-HMAC-SHA256"), ("aead", "Fernet (AES-128-CBC with HMAC-SHA256)")),
               {"iterations": 600000}),
    "0x0901": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")),
               {"root_salt": "dockvault-name-bi-key-v1", "root_info": "filename-blind-index",
                "vault_salt": "dockvault-name-bi-vault-v1"}),
    "0x0902": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")), {"hkdf_salt": "dockvault-upload-marker-bi-v1"}),
    "0x0903": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")), {"hkdf_salt": "dockvault-content-mac-v1"}),
    "0x0904": (None, (("mac", "HMAC-SHA256"),), {"key_label": "|sign-in-name-key"}),
    "0x0905": (None, (("mac", "HMAC-SHA256"),),
               {"key_label": "dockvault audit fingerprint key",
                "derived_key_label": "dockvault audit fingerprint key, derived from the encryption key",
                "key_id_label": "dockvault audit fingerprint key id"}),
    "0x0906": (None, (("mac", "HMAC-SHA256"),), {}),
    "0x0907": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")),
               {"hkdf_salt": "dockvault-vault-unlock-receipt-v1", "hkdf_info": "vault-unlock-receipt",
                "mac_label": "dvunlock-receipt-v1\x00"}),
    "0x0908": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")),
               {"hkdf_info": "dockvault web push call tag v1", "tag_prefix": "ended-call-", "tag_hex": 16}),
    "0x0909": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")),
               {"hkdf_salt": "dockvault-vault-receipt-v1", "hkdf_info": "vault-receipt",
                "mac_label": "dvvault-receipt-v1\x00", "mark_label": "dvvault-receipt-mark-v1\x00"}),
    "0x0911": (None, (("hash", "SHA-256"),), {}),
    "0x0912": (None, (("hash", "SHA-256"),), {}),
    "0x0913": (None, (("hash", "SHA-256"),), {}),
    "0x0914": (None, (("hash", "SHA-256"),), {}),
    "0x0915": (None, (("hash", "SHA-256"),), {"label": "dvaudit-erase-subject-v1\x00"}),
    "0x0a01": (None, (("mac", "HMAC-SHA256"),), {}),
    "0x0a02": (None, (("mac", "HMAC-SHA384"),), {}),
    "0x0a03": (None, (("mac", "HMAC-SHA512"),), {}),
    "0x0a11": (None, (("mac", "HMAC-SHA1"),), {"digits": 6, "period": 30}),
    "0x0b01": (None, (("hash", "SHA-256"), ("mac", "HMAC-SHA256"), ("kdf", "HKDF-SHA256")),
               {"format": 1, "key_salt": "dockvault-audit-chain-key-v1", "key_info": "audit-chain-v1"}),
    "0x0b11": (None, (("kdf", "HKDF-SHA256"), ("mac", "HMAC-SHA256")),
               {"hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-resume-frame-mac-v1"}),
    "0x0c11": (None, (("signature", "ECDSA P-256 with SHA-256"), ("hash", "SHA-256")), {"cose_name": "ES256"}),
    "0x0c12": (None, (("signature", "RSASSA-PKCS1-v1_5 with SHA-256"), ("hash", "SHA-256")),
               {"cose_name": "RS256", "rsa_min_bits": 2048}),
    "0x0c13": (None, (("signature", "Ed25519"), ("hash", "SHA-256")), {"cose_name": "EdDSA"}),
    "0x0c21": (None, (("signature", "RSASSA-PKCS1-v1_5 with SHA-256"), ("hash", "SHA-256")),
               {"jose_alg": "RS256", "rsa_min_bits": 2048}),
    "0x0c22": (None, (("signature", "RSASSA-PSS with SHA-256"), ("hash", "SHA-256")),
               {"jose_alg": "PS256", "rsa_min_bits": 2048}),
    "0x0c23": (None, (("signature", "ECDSA P-256 with SHA-256"), ("hash", "SHA-256")), {"jose_alg": "ES256"}),
    "0x02d1": ("dv-key-mlkem1024-p384-cg", (("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"),
                                            ("aead", "AES-256-GCM")),
               {"info_label": "dv-call-half", "half_length": 32}),
    "0x02d2": (None, (("kdf", "HKDF-SHA384"), ("hash", "SHA-384"), ("aead", "AES-256-GCM")),
               {"pair_label": "dv-call-pair v1", "secret_label": "dv-call-secret v1",
                "list_label": "dv-call-list v1", "mark_label": "dv-call-mark v1",
                "secret_length": 32, "mark_length": 16}),
    "0x0341": (None, (("kdf", "HKDF-SHA384"), ("kdf", "HKDF-SHA512"), ("aead", "AES-256-GCM")),
               {"direct_label": "dv-call-direct v1", "sender_label": "dv-call-sender v1", "sframe_suite": 5}),
    "0x0331": (None, (("kem", "ECDH P-256"), ("kdf", "HKDF-SHA256"), ("aead", "AES-128-GCM")),
               {"content_encoding": "aes128gcm", "record_content_bytes": 1024}),
    "0x0c31": (None, (("kdf", "HKDF-SHA256"), ("signature", "ECDSA P-256 with SHA-256")),
               {"hkdf_info": "dockvault web push vapid v1", "jose_alg": "ES256", "token_seconds": 43200}),
}

# Every suite that names a body: id -> how its wraps are sealed to the recipient's key. The body picks the code that
# seals and opens a wrap, so a suite in use keeps it: a wrap written one way read the other is not that wrap. The
# version-1 and version-2 wraps were all a key agreement followed by the vault's own key derivation and cipher before
# the field existed; the version-3 wraps are one HPKE message. Add a line when a suite
# with a body comes into use; never edit one.
BODIES = {
    "0x0201": "kem-dem",
    "0x0202": "kem-dem",
    "0x0203": "kem-dem",
    "0x0204": "hpke",
    "0x0211": "kem-dem",
    "0x0212": "kem-dem",
    "0x0213": "hpke",
    "0x0221": "kem-dem",
    "0x0222": "kem-dem",
    "0x0223": "hpke",
    "0x0231": "kem-dem",
    "0x0232": "hpke",
    "0x0241": "kem-dem",
    "0x0242": "hpke",
    "0x0261": "kem-dem",
    "0x0262": "hpke",
    "0x0271": "kem-dem",
    "0x0272": "hpke",
    "0x0281": "kem-dem",
    "0x0291": "kem-dem",
    "0x02a1": "kem-dem",
    "0x02b1": "kem-dem",
    "0x02c1": "kem-dem",
    # Half of the secret two browsers in a call share, sealed to the key the other made for the call: not a wrap
    # (the registry's HPKE_CALL_HALF).
    "0x02d1": "hpke",
    # A proof of possession sealed to a hybrid key: the challenge, not a wrap (the registry's HPKE_PROOF).
    "0x0705": "hpke",
}

# The registry kinds key_wrap_algorithms serves, and the set of labels it accepts for each.
WRAP_VIEW = {
    "wrap-direct": ("DIRECT_DEK_ALGOS", "DIRECT_DEK_ALGO"),
    "wrap-teampriv": ("TEAMPRIV_ALGOS", "TEAMPRIV_ALGO"),
    "wrap-index": ("NAME_INDEX_ALGOS", "NAME_INDEX_ALGO"),
}

# The ordered list of wrap levels as it shipped, lowest first: name -> (post_quantum, the suites it ranks). A floor
# names a level by its place here, so the shipped levels keep their order and their suites; a new level is added
# where it ranks, with a line of its own. A suite of a new kind joins the level of its construction and key, after
# those there: nothing stored under an earlier one ranks differently for it.
WRAP_ORDER = {
    "p384-v1": (False, ("dv-wrap-direct-default-label", "dv-wrap-direct-p384-aeskw-v1", "dv-wrap-team-p384-aeskw-v1",
                        "dv-wrap-teampriv-p384-gcm-v1")),
    "p384-v2": (False, ("dv-wrap-direct-p384-gcm-v2", "dv-wrap-team-p384-gcm-v2", "dv-wrap-teampriv-p384-gcm-v2",
                        "dv-wrap-index-p384-gcm-v2", "dv-wrap-linktoken-p384-gcm-v2")),
    "note-p384-v4": (False, ("dv-wrap-note-p384-gcm-v4", "dv-wrap-notelink-p384-gcm-v4")),
    "note-copy-p384-v4": (False, ("dv-wrap-notecopy-p384-gcm-v4",)),
    "calendar-p384-v4": (False, ("dv-wrap-event-p384-gcm-v4", "dv-wrap-answer-p384-gcm-v4",
                                 "dv-wrap-book-p384-gcm-v4", "dv-wrap-roster-p384-gcm-v4")),
    "mlkem1024-p384-v3": (True, ("dv-wrap-direct-mlkem1024-p384-v3", "dv-wrap-team-mlkem1024-p384-v3",
                                "dv-wrap-teampriv-mlkem1024-p384-v3", "dv-wrap-index-mlkem1024-p384-v3",
                                "dv-wrap-linktoken-mlkem1024-p384-v3")),
    "note-mlkem1024-p384-v4": (True, ("dv-wrap-note-mlkem1024-p384-v4", "dv-wrap-notelink-mlkem1024-p384-v4")),
}


def _shipped() -> dict:
    return json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def browser_view() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser reader cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS), "view"], capture_output=True, text=True, timeout=120,
                          encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


# =================================================================================================
# The file and its two readers
# =================================================================================================

def test_the_browser_copy_is_the_file_byte_for_byte():
    script = SCRIPT.read_bytes().decode("utf-8")
    assert script.count(BEGIN) == 1 and script.count(END) == 1, "the marker lines moved"
    copy = script.split(BEGIN, 1)[1].split(END, 1)[0]
    assert copy == REGISTRY_FILE.read_bytes().decode("utf-8"), (
        "static/js/crypto_suites.js carries another registry than docs/crypto-suites.json: copy the "
        "file, unchanged, between the two marker lines")


def test_the_two_readers_build_the_same_view(browser_view):
    assert browser_view == crypto_suites.REGISTRY.canonical()


def _as_the_file_says(suite: dict) -> dict:
    """A suite as a reader's view holds it: every field, the optional ones at their defaults."""
    full = {"label": None, "label_field": None, "key_suite": None, "body": None, "params": {}, "source": []}
    full.update(suite)
    return full


def test_the_python_view_is_the_file():
    data = _shipped()
    view = crypto_suites.REGISTRY.canonical()
    assert view["schema_version"] == data["schema_version"]
    assert view["kinds"] == data["kinds"]
    assert view["suites"] == [_as_the_file_says(s) for s in data["suites"]]
    assert view["wrap_order"] == data["wrap_order"]


def test_the_derived_answers_follow_from_the_file():
    data = _shipped()
    derived = crypto_suites.REGISTRY.canonical()["derived"]
    assert set(derived) == {k["name"] for k in data["kinds"]}
    for kind in data["kinds"]:
        mine = [s for s in data["suites"] if s["kind"] == kind["name"]]
        assert derived[kind["name"]] == {
            "preferred": [s["name"] for s in mine if s["status"] == "preferred"],
            "labels": sorted(s["label"] for s in mine if "label" in s),
            "usable": [s["name"] for s in mine if s["status"] != "reserved"],
        }, kind["name"]


# =================================================================================================
# The registry against the code
# =================================================================================================

def test_every_label_key_wrap_algorithms_knows_is_in_the_registry_under_its_kind():
    for kind, (accepted, written) in WRAP_VIEW.items():
        labels = getattr(key_wrap_algorithms, accepted)
        assert labels, accepted
        for label in labels:
            suite = crypto_suites.REGISTRY.by_label(label)
            assert suite is not None, f"{label!r} ({accepted}) is not in the registry"
            assert suite.kind == kind, f"{label!r} is a {suite.kind} label in the registry, not {kind}"
        assert labels == crypto_suites.REGISTRY.labels(kind), (
            f"{accepted} and the registry's {kind} labels differ")
        preferred = crypto_suites.REGISTRY.preferred(kind)
        assert [s.label for s in preferred] == [getattr(key_wrap_algorithms, written)], (
            f"{written} is not the label of the registry's preferred {kind} suite")


def test_every_label_constant_of_key_wrap_algorithms_is_in_the_registry():
    """Every exported string constant of the module names a registry suite, of a kind the module serves.

    The module's sets are checked above; this also catches a constant added on its own, outside them.
    """
    constants = {name: value for name, value in vars(key_wrap_algorithms).items()
                 if name.isupper() and not name.startswith("_") and isinstance(value, str)}
    assert constants, "the module exports no label constants"
    for name, value in constants.items():
        suite = crypto_suites.REGISTRY.by_label(value)
        assert suite is not None, f"{name} = {value!r} is not in the registry"
        assert suite.kind in WRAP_VIEW, (name, suite.kind)


def test_every_label_literal_in_key_wrap_algorithms_is_in_the_registry():
    """A label written into the module's source, in any form, must be a registry label."""
    tree = ast.parse((ROOT / "app" / "core" / "key_wrap_algorithms.py").read_text(encoding="utf-8"))
    looks_like_a_label = re.compile(r"ECDH-[0-9A-Z-]+")
    found = [node.value for node in ast.walk(tree)
             if isinstance(node, ast.Constant) and isinstance(node.value, str)
             and looks_like_a_label.fullmatch(node.value)]
    for label in found:
        assert crypto_suites.REGISTRY.by_label(label) is not None, f"{label!r} is not in the registry"


def _python_literals(path: Path) -> set:
    """The string and bytes literals of a Python file, docstrings and bare strings left out."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bare = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr)}
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and id(node) not in bare:
            if isinstance(node.value, str):
                found.add(node.value)
            elif isinstance(node.value, bytes):
                found.add(node.value.decode("latin-1"))
    return found


_JS_QUOTED = re.compile(r"""'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)\"""")
_JS_TEMPLATE = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S)


def _js_literals(path: Path) -> set:
    """The string literals of a JavaScript file, and the fixed parts of its template literals."""
    code = strip_comments(path.read_text(encoding="utf-8"))
    found = set()
    for match in _JS_QUOTED.finditer(code):
        found.add(match.group(1) if match.group(1) is not None else match.group(2))
    for match in _JS_TEMPLATE.finditer(code):
        found.update(re.split(r"\$\{[^}]*\}", match.group(1)))
    return found


def _literals(path: Path) -> set:
    return _python_literals(path) if path.suffix == ".py" else _js_literals(path)


def test_the_literal_readers_find_what_they_should_and_not_a_comment(tmp_path):
    """The instrument, checked against a known answer before it is trusted with the registry."""
    js_file = tmp_path / "sample.js"
    js_file.write_text("// 'only-in-a-line-comment'\n/* \"only-in-a-block-comment\" */\n"
                       "const a = 'in-code-single', b = \"in-code-double\";\n"
                       "const c = `prefix|${a}|suffix`; // 'trailing-comment'\n", encoding="utf-8")
    js = _js_literals(js_file)
    assert {"in-code-single", "in-code-double", "prefix|", "|suffix"} <= js
    assert not js & {"only-in-a-line-comment", "only-in-a-block-comment", "trailing-comment"}, js
    py_file = tmp_path / "sample.py"
    py_file.write_text('"""only-in-a-docstring"""\n# \'only-in-a-comment\'\n'
                       "A = b'in-code-bytes'\nB = f'{A}:in-code-fstring'\n", encoding="utf-8")
    py = _python_literals(py_file)
    assert {"in-code-bytes", ":in-code-fstring"} <= py
    assert not py & {"only-in-a-docstring", "only-in-a-comment"}, py
    # And on the real files, a label each is known to write.
    assert "dockvault-zk-dek-direct-v2" in _js_literals(ROOT / "static" / "js" / "ecc_crypto.js")
    assert "dockvault-gcm-chunk-subkey-v1" in _python_literals(ROOT / "app" / "core" / "security.py")


def test_every_source_a_suite_names_exists():
    for s in crypto_suites.REGISTRY.suites:
        for path in s.source:
            assert (ROOT / path).is_file(), f"{s.name}: {path} does not exist"


def test_every_string_param_is_written_by_a_source_the_suite_names():
    """A registry that records a derivation label the code does not use describes some other code."""
    cache = {}
    missing = []
    for s in crypto_suites.REGISTRY.suites:
        literals = set()
        for path in s.source:
            if path not in cache:
                cache[path] = _literals(ROOT / path)
            literals |= cache[path]
        for key, value in s.params.items():
            if isinstance(value, str) and value not in literals:
                missing.append(f"{s.name}.params.{key} = {value!r} is in none of {list(s.source)}")
    assert not missing, "\n".join(missing)


# =================================================================================================
# What has shipped never changes
# =================================================================================================

# What a value the vault keeps or hands out opens with, to name how it was made: letters, a version and a colon.
_MARKER = re.compile(r"[a-z]+[0-9]+:")
# Such markers that name no suite: the value holds no protected text.
_NO_SUITE = {
    "dvstate1:": "the audit chain's state as the host keeps it: digests, a generation and counts",
    "sha256:": "a digest of a sign-in provider's session id that is longer than its column",
    "kc1:": "the id of the audit chain's key: part of a keyed hash of a fixed text",
}


def _markers_in_the_code() -> dict:
    found = {}
    for path in sorted((ROOT / "app").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and _MARKER.fullmatch(node.value):
                found.setdefault(node.value, path.name)
    return found


def test_every_marker_a_sealed_value_opens_with_is_the_label_of_a_suite():
    """The seals of chats and rooms had their marker in the code and no entry here. A new marker is a new suite, or
    is named above with what it stands for."""
    labels = {s.label for s in crypto_suites.REGISTRY.suites if s.label}
    found = _markers_in_the_code()
    assert {"nenc1:", "cenc1:", "chenc1:", "dvss1:"} <= set(found), "the reading finds the markers there are"
    missing = {marker: where for marker, where in found.items() if marker not in labels | set(_NO_SUITE)}
    assert not missing, f"add the suite these name to docs/crypto-suites.json: {missing}"
    assert set(_NO_SUITE) <= set(found) and not set(_NO_SUITE) & labels, "an entry above is out of date"


def test_no_pinned_entry_changed_or_went_away():
    now = {s.id: (s.name, s.kind, s.label) for s in crypto_suites.REGISTRY.suites}
    for suite_id, pinned in PINNED.items():
        assert suite_id in now, f"{suite_id} {pinned[0]} was removed; an entry stays, with its status changed"
        assert now[suite_id] == pinned, f"{suite_id} changed from {pinned} to {now[suite_id]}"


def test_every_entry_is_pinned():
    unpinned = sorted(set(s.id for s in crypto_suites.REGISTRY.suites) - set(PINNED))
    assert not unpinned, f"pin these new entries in PINNED: {unpinned}"


def test_the_pins_reuse_no_id_name_or_label():
    names = [p[0] for p in PINNED.values()]
    labels = [p[2] for p in PINNED.values() if p[2] is not None]
    assert len(set(names)) == len(names) and len(set(labels)) == len(labels)


def _as_released(entry: dict) -> tuple:
    """What a number may never lose or change once a release has it. A reserved entry says who it is and its
    algorithms; its numbers and its body may still be filled in, when it comes into use."""
    parts = (entry["name"], entry["kind"], entry.get("label"),
             tuple((c["role"], c["alg"]) for c in entry.get("components", ())))
    return parts if entry["status"] == "reserved" else (*parts, entry.get("params"), entry.get("body"))


def _otherwise(released: list, now: list) -> list:
    """The entries of ``released`` that ``now`` has no longer, or with another meaning."""
    here = {entry["id"]: entry for entry in now}
    wrong = []
    for entry in released:
        was, is_ = _as_released(entry), _as_released(here[entry["id"]]) if entry["id"] in here else ()
        if is_[:len(was)] != was:
            wrong.append((entry["id"], was, is_))
    return wrong


def test_every_number_a_release_gave_out_means_what_it_meant_there():
    """Mutations: a released number gets another name, kind, algorithm or purpose; one is taken away."""
    def git(*words):
        return subprocess.run(["git", *words], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=60)

    now = json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))["suites"]
    seen = {}
    for tag in re.findall(r"^v\d+\.\d+\.\d+$", git("tag", "-l", "v*").stdout, re.M):
        old = git("show", f"{tag}:docs/crypto-suites.json")
        if old.returncode == 0:
            seen[tag] = _otherwise(json.loads(old.stdout)["suites"], now)
    assert {"v0.38.1", "v0.40.0"} <= set(seen), "this test needs the release tags (a full clone)"
    assert {tag: wrong for tag, wrong in seen.items() if wrong} == {}


@pytest.mark.parametrize("change", [
    {"name": "dv-another"}, {"kind": "wrap-other"}, {"label": "ANOTHER"}, {"body": "another"},
    {"components": []}, {"params": {"version": 2, "purpose": 0x7f}}, {"id": "0x7fff"},
])
def test_another_meaning_of_a_number_in_use_is_seen(change):
    (entry,) = [s for s in json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))["suites"] if s["id"] == "0x0203"]
    assert _otherwise([entry], [entry]) == [] and _otherwise([entry], [{**entry, "summary": "Said better."}]) == []
    assert [one[0] for one in _otherwise([entry], [{**entry, **change}])] == ["0x0203"]


def test_no_reserved_entry_came_to_name_other_algorithms():
    now = {s.id: tuple(c.alg for c in s.components) for s in crypto_suites.REGISTRY.suites}
    for suite_id, algs in RESERVED_ALGS.items():
        assert suite_id in now, f"{suite_id} was removed; an entry stays, with its status changed"
        assert now[suite_id] == algs, (f"{suite_id} {PINNED[suite_id][0]} named {algs} and now names "
                                       f"{now[suite_id]}: other algorithms are another entry")


def test_every_reserved_entry_has_its_algorithms_pinned():
    reserved = {s.id for s in crypto_suites.REGISTRY.suites if s.status == "reserved"}
    unpinned = sorted(reserved - set(RESERVED_ALGS))
    assert not unpinned, f"pin the algorithms of these reserved entries in RESERVED_ALGS: {unpinned}"


def _meaning(suite) -> tuple:
    return (suite.key_suite, tuple((c.role, c.alg) for c in suite.components), dict(suite.params))


def test_no_suite_in_use_came_to_mean_something_else():
    now = {s.id: s for s in crypto_suites.REGISTRY.suites}
    changed = []
    for suite_id, pinned in IN_USE.items():
        assert suite_id in now, f"{suite_id} was removed; an entry stays, with its status changed"
        suite = now[suite_id]
        # A suite in use has stored objects or messages behind it; reserved means nothing reads them.
        assert suite.usable, f"{suite_id} {suite.name} was in use and is now reserved: nothing would read its data"
        if _meaning(suite) != pinned:
            changed.append(f"{suite_id} {suite.name} was {pinned} and is now {_meaning(suite)}")
    assert not changed, "a suite in use keeps its key type, components and params; another is another entry:\n" + (
        "\n".join(changed))


def test_every_body_is_pinned_and_none_changed():
    now = {s.id: s.body for s in crypto_suites.REGISTRY.suites if s.body is not None}
    for suite_id, body in BODIES.items():
        assert suite_id in now, f"{suite_id} {PINNED[suite_id][0]} was sealed by {body!r} and now names no body"
        assert now[suite_id] == body, (f"{suite_id} {PINNED[suite_id][0]} changed its body from {body!r} to "
                                       f"{now[suite_id]!r}")
    unpinned = sorted(set(now) - set(BODIES))
    assert not unpinned, f"pin the body of these suites in BODIES: {unpinned}"


def test_every_wrap_in_use_to_a_key_names_its_body_and_nothing_else_does():
    """A wrap to a recipient's key is opened by the code its body picks; a suite of any other shape has none, but one
    in use that seals one short random value to a hybrid key with HPKE (the registry's HPKE_SHORT: the challenge of a
    proof of possession, half of a call's secret), whose body is "hpke" and nothing else."""
    for s in crypto_suites.REGISTRY.suites:
        wraps_to_a_key = s.usable and s.kind.startswith("wrap-") and s.key_suite is not None
        sealed_short = (s.usable and s.kind in crypto_suites.HPKE_SHORT and s.key_suite == "dv-key-mlkem1024-p384-cg"
                        and s.body is not None)
        if sealed_short:
            assert s.body == "hpke", (s.name, s.body)
            continue
        assert (s.body is not None) == wraps_to_a_key, (s.name, s.kind, s.key_suite, s.body)


def test_every_suite_in_use_has_its_meaning_pinned():
    in_use = {s.id for s in crypto_suites.REGISTRY.suites if s.usable}
    unpinned = sorted(in_use - set(IN_USE))
    assert not unpinned, f"pin the key type, components and params of these suites in IN_USE: {unpinned}"


# =================================================================================================
# The ordered list of wrap levels
# =================================================================================================

def _browser_order() -> list:
    node = shutil.which("node")
    assert node, "Node is required: the browser reader cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS), "order"], capture_output=True, text=True, timeout=120,
                          encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_the_ordered_list_matches_in_both_readers_and_the_file():
    """Each reader keeps the file's order, gives each level its place in it, and ranks each suite where the file
    does: a reader that sorted, reversed or dropped a level would rank a floor differently from the other."""
    r = crypto_suites.REGISTRY
    file_order = [level["name"] for level in _shipped()["wrap_order"]]
    python = [{"name": level.name, "position": r.wrap_position(level.name),
               "ranked": [r.wrap_level_of(name).name for name in level.suites]} for level in r.wrap_order]
    assert [level["name"] for level in python] == file_order
    assert [level["position"] for level in python] == list(range(len(file_order)))
    assert all(set(level["ranked"]) == {level["name"]} for level in python)
    assert _browser_order() == python


def test_the_shipped_wrap_levels_keep_their_order_and_their_suites():
    now = [(level.name, (level.post_quantum, level.suites)) for level in crypto_suites.REGISTRY.wrap_order]
    shipped = [(name, pinned) for name, pinned in now if name in WRAP_ORDER]
    assert [name for name, _ in shipped] == list(WRAP_ORDER), "a shipped wrap level moved or disappeared"
    for name, pinned in shipped:
        assert pinned == WRAP_ORDER[name], f"the wrap level {name} changed: it was {WRAP_ORDER[name]}"
    unpinned = sorted(name for name, _ in now if name not in WRAP_ORDER)
    assert not unpinned, f"pin these wrap levels in WRAP_ORDER: {unpinned}"


def test_every_wrap_to_a_key_is_ranked_in_one_level():
    """Every suite that wraps to a key, in use or reserved, has a place in the list, so a floor can rank it."""
    ranked = [name for level in crypto_suites.REGISTRY.wrap_order for name in level.suites]
    wraps = [s.name for s in crypto_suites.REGISTRY.suites if s.kind.startswith("wrap-") and s.key_suite is not None]
    assert sorted(ranked) == sorted(wraps)
    assert len(set(ranked)) == len(ranked)


def test_the_levels_this_build_writes_hold_exactly_the_preferred_wraps_to_a_key():
    """One level for a vault's keys, one for a note's, one for a copy of a note that is sent to somebody and one for the
    calendar's, and no level that holds two."""
    r = crypto_suites.REGISTRY
    of = {**dict.fromkeys(("wrap-note", "wrap-notelink"), "notes"), "wrap-notecopy": "copies",
          **dict.fromkeys(("wrap-event", "wrap-answer", "wrap-book", "wrap-roster"), "calendar")}
    assert all(len({of.get(r.by_name(n).kind) for n in level.suites}) == 1 for level in r.wrap_order)
    for whose, name, hybrid in ((None, "p384-v2", "mlkem1024-p384-v3"),
                                ("notes", "note-p384-v4", "note-mlkem1024-p384-v4"),
                                ("copies", "note-copy-p384-v4", None), ("calendar", "calendar-p384-v4", None)):
        preferred = {s.name for s in r.suites if s.kind.startswith("wrap-") and s.key_suite is not None
                     and s.status == "preferred" and of.get(s.kind) == whose}
        written = [level for level in r.wrap_order if set(level.suites) == preferred]
        assert [(level.name, level.post_quantum) for level in written] == [(name, False)]
        assert hybrid is None or r.wrap_level(hybrid).post_quantum
    assert [level.name for level in r.wrap_order if level.post_quantum] == ["mlkem1024-p384-v3",
                                                                            "note-mlkem1024-p384-v4"]


def test_the_list_of_purposes_is_the_registrys():
    """One byte, one meaning, in every version of the family (docs/design/vault-crypto-suite-registry.md)."""
    text = (ROOT / "docs" / "design" / "vault-crypto-suite-registry.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| `0x([0-9a-f]{2})` \| `([a-z-]+)` \| ([0-9, ]+) \|$", text, re.M)
    listed = {(int(number, 16), kind): sorted(int(v) for v in versions.split(",")) for number, kind, versions in rows}
    used = {}
    for suite in crypto_suites.REGISTRY.suites:
        if "purpose" in suite.params:
            used.setdefault((suite.params["purpose"], suite.kind), set()).add(suite.params["version"])
    assert listed == {key: sorted(versions) for key, versions in used.items()}
    numbers = [number for number, _ in listed]
    held = [int(number, 16) for number in re.findall(r"^\| `0x([0-9a-f]{2})` \| [A-Z]", text, re.M)]
    assert numbers == sorted(numbers) and held == sorted(held) and len(numbers) == len(rows)
    # Every number has one line, in one of the two lists: no suite has a number that is held for later.
    assert sorted(numbers + held) == list(range(1, 0x14))
