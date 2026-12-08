"""The suite registry, its two readers and the code it describes must say the same thing.

docs/crypto-suites.json is one file with three readings: the Python reader's, the browser reader's
(from the copy inside static/js/crypto_suites.js), and the code's own, in the labels and constants it
writes. Each test here fails on a different way for them to drift apart:

  * the browser's copy is not the file, byte for byte;
  * the two readers build different views, or a view that is not the file;
  * a label key_wrap_algorithms knows is not in the registry, or is there under another kind;
  * a label, salt or info string the registry records is not in the source that writes it;
  * an id, a name, a kind or a label that has shipped changes or disappears;
  * a reserved entry comes to name other algorithms.

The last two are what "never reused, never changes meaning" means in practice: PINNED below lists every
entry, and RESERVED_ALGS the algorithms of every reserved one. Adding a suite adds a line there; changing
a line there is a change of meaning, and it shows.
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
    "0x0201": ("dv-wrap-direct-default-label", "wrap-direct", "ECDH-AES-256-GCM"),
    "0x0202": ("dv-wrap-direct-p384-aeskw-v1", "wrap-direct", "ECDH-P384-AES-KW"),
    "0x0203": ("dv-wrap-direct-p384-gcm-v2", "wrap-direct", "ECDH-P384-AES-GCM-DIRECT-V2"),
    "0x0204": ("dv-wrap-direct-mlkem1024-p384-v3", "wrap-direct", None),
    "0x0211": ("dv-wrap-team-p384-aeskw-v1", "wrap-team", None),
    "0x0212": ("dv-wrap-team-p384-gcm-v2", "wrap-team", None),
    "0x0213": ("dv-wrap-team-mlkem1024-p384-v3", "wrap-team", None),
    "0x0221": ("dv-wrap-teampriv-p384-gcm-v1", "wrap-teampriv", "ECDH-P384-AES-GCM-TEAMPRIV"),
    "0x0222": ("dv-wrap-teampriv-p384-gcm-v2", "wrap-teampriv", "ECDH-P384-AES-GCM-TEAMPRIV-V2"),
    "0x0223": ("dv-wrap-teampriv-mlkem1024-p384-v3", "wrap-teampriv", None),
    "0x0231": ("dv-wrap-index-p384-gcm-v2", "wrap-index", "ECDH-P384-AES-GCM-NAMEIDX-V2"),
    "0x0232": ("dv-wrap-index-mlkem1024-p384-v3", "wrap-index", None),
    "0x0241": ("dv-wrap-linktoken-p384-gcm-v2", "wrap-linktoken", None),
    "0x0242": ("dv-wrap-linktoken-mlkem1024-p384-v3", "wrap-linktoken", None),
    "0x0251": ("dv-wrap-proofkey-gcm-v2", "wrap-proofkey", None),
    "0x0301": ("dv-content-zk-gcm-legacy", "content-zk", None),
    "0x0302": ("dv-content-zk-gcm-v2", "content-zk", None),
    "0x0311": ("dv-content-server-fernet-stream", "content-server", None),
    "0x0312": ("dv-content-server-gcm-0x10", "content-server", None),
    "0x0313": ("dv-content-server-gcm-0x20", "content-server", None),
    "0x0314": ("dv-content-server-gcm-sha384", "content-server", None),
    "0x0321": ("dv-content-staging-gcm-v1", "content-staging", None),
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
    "0x0711": ("dv-keycheck-dek-v1", "key-check", None),
    "0x0712": ("dv-keycheck-lineage-v1", "key-check", None),
    "0x0721": ("dv-fingerprint-p384-sha256", "fingerprint", None),
    "0x0722": ("dv-fingerprint-p384-raw-sha256", "fingerprint", None),
    "0x0723": ("dv-fingerprint-sha384", "fingerprint", None),
    "0x0731": ("dv-pkce-s256", "pkce", "S256"),
    "0x0801": ("dv-seal-name-server-v1", "field-seal", None),
    "0x0802": ("dv-seal-note-v1", "field-seal", "nenc1:"),
    "0x0803": ("dv-seal-case-v1", "field-seal", "cenc1:"),
    "0x0804": ("dv-seal-erased-name-v1", "field-seal", "en1:"),
    "0x0805": ("dv-seal-upload-marker-v1", "field-seal", None),
    "0x0811": ("dv-sealed-secret-fernet", "sealed-secret", None),
    "0x0812": ("dv-sealed-secret-aes256gcm-v1", "sealed-secret", None),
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
    "0x0314": ("HKDF-SHA384", "AES-256-GCM"),
    "0x0413": ("HKDF-SHA384", "HMAC-SHA384"),
    "0x0503": ("named by an envelope-kdf suite", "AES-256-GCM"),
    "0x0512": ("PBKDF2-HMAC-SHA512",),
    "0x0513": ("Argon2id",),
    "0x0602": ("PBKDF2-HMAC-SHA512",),
    "0x0704": ("MLKEM1024-P384", "HKDF-SHA384", "HMAC-SHA384"),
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

# The registry kinds key_wrap_algorithms serves, and the set of labels it accepts for each.
WRAP_VIEW = {
    "wrap-direct": ("DIRECT_DEK_ALGOS", "DIRECT_DEK_ALGO"),
    "wrap-teampriv": ("TEAMPRIV_ALGOS", "TEAMPRIV_ALGO"),
    "wrap-index": ("NAME_INDEX_ALGOS", "NAME_INDEX_ALGO"),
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
    full = {"label": None, "label_field": None, "key_suite": None, "params": {}, "source": []}
    full.update(suite)
    return full


def test_the_python_view_is_the_file():
    data = _shipped()
    view = crypto_suites.REGISTRY.canonical()
    assert view["schema_version"] == data["schema_version"]
    assert view["kinds"] == data["kinds"]
    assert view["suites"] == [_as_the_file_says(s) for s in data["suites"]]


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
