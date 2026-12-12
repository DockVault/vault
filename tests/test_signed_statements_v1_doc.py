"""The signed statements of version 1: the document, the suite registry and the client crypto-error contract agree.

Specified by ``docs/design/vault-signed-statements-v1.md``. No build signs or verifies a statement yet: these hold the
document to the registry and to the contract before one does. The suite it names exists, is reserved and carries
nothing to act on; the prefixes keep the rules of its section 4; its field tables are the format this file holds as
its own copy, and the sizes of its section 6 are recomputed from them; its reading steps are in order and answer
only with the contract's codes; and the worked example is rebuilt here from its values, and its signature checked.

Offline: the standard library, pyca's ``cryptography`` for the example's signature, the documents and the registry.
"""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from app.core.crypto_suites import REGISTRY


pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "design" / "vault-signed-statements-v1.md"
CONTRACT = ROOT / "docs" / "design" / "vault-client-crypto-errors-v1.md"
ENVELOPE = ROOT / "docs" / "design" / "vault-private-key-envelope-v2.md"
SPEC = "docs/design/vault-signed-statements-v1.md"

SUITE = "0x0c01"
SUITE_NAME = "dv-sig-ecdsa-p384-sha384"
NEVER = {"0x0000", "0xffff"}

# The format, as this file holds it: the document's tables must say the same.
MAGIC = b"DVST"
HEADER_BYTES = 8
SIGNATURE_BYTES = 96
CEILING = 65_536
P384_N = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
ENCODINGS = {"uuid": 36, "u8": 1, "u16": 2, "u32": 4, "hash": 48, "check": 32, "list": None}
SIGNER = [("signer_id", "uuid"), ("signer_generation", "u32"), ("signer_key_hash", "hash")]
TYPES = {
    0x01: ("key epoch", "dockvault-key-epoch v1", "5.1 Key epoch (`0x01`)",
           [("vault_id", "uuid"), ("mode", "u8"), ("epoch", "u32"), ("team_generation", "u32"),
            ("key_check", "check"), ("components", "list"), ("wrap_suites", "list")]),
    0x02: ("reset", "dockvault-key-reset v1", "5.2 Reset (`0x02`)",
           [("vault_id", "uuid"), ("previous_epoch", "u32"), ("new_epoch", "u32"), ("previous_epoch_statement", "hash"),
            ("new_epoch_statement", "hash")]),
    0x03: ("key bundle", "dockvault-key-bundle v1", "5.3 Key bundle (`0x03`)",
           [("sequence", "u32"), ("components", "list")]),
    0x04: ("vault suite", "dockvault-vault-suite v1", "5.4 Vault suite (`0x04`)",
           [("vault_id", "uuid"), ("key_suites", "list"), ("sequence", "u32")]),
}
# (fewest, most, entry bytes) of each list, and the parts of an entry.
LISTS = {
    (0x01, "components"): (1, 8, 51, ("u8", "u16", "hash")),
    (0x01, "wrap_suites"): (1, 16, 2, ("u16",)),
    (0x03, "components"): (2, 16, 54, ("u16", "u32", "hash")),
    (0x04, "key_suites"): (0, 16, 2, ("u16",)),
}
STEPS = ["family", "version", "size", "type", "suite", "fields", "signature encoding", "signer", "signature",
         "subject"]
REASONS = {"malformed", "wrong-type", "wrong-signer", "bad-signature", "wrong-subject", "stale"}
RESULTS = ["verified", "unsupported", "unverified"]


def _doc() -> str:
    return DOC.read_text(encoding="utf-8")


def _section(heading: str, text: str | None = None) -> str:
    """One section, from its heading to the next heading of the same or a higher level."""
    text = _doc() if text is None else text
    start = text.index(heading + "\n")
    level = len(heading) - len(heading.lstrip("#"))
    rest = text[start + len(heading):]
    m = re.search(r"\n#{1,%d} " % level, rest)
    return text[start:start + len(heading) + (m.start() if m else len(rest))]


def _flat(text: str) -> str:
    return " ".join(text.split())


def _field_rows(heading: str) -> list:
    """(field, encoding, holds) for each row of a field table."""
    return re.findall(r"^\| `([a-z_]+)` \| `([a-z0-9]+)` \| (.+?) \|$", _section(heading), re.M)


def _encoding_rows() -> dict:
    rows = re.findall(r"^\| `([a-z0-9]+)` \| ([^|]+?) \| ([^|]+?) \|$", _section("### 3.2 The fields"), re.M)
    return {name: size for name, size, _rule in rows}


def _header_rows() -> list:
    return re.findall(r"^\| (\d+) \| (\d+) \| ([a-z]+) \| (.+?) \|$", _section("### 3.1 The header"), re.M)


def _prefix_rows() -> list:
    """(type byte, name, prefix, bytes) for each row of the prefix table."""
    rows = re.findall(r"^\| `(0x0[0-9a-f])` \| ([a-z ]+?) \| `([^`]+)` \| (\d+) \|$",
                      _section("## 4. The message and the prefixes"), re.M)
    return [(int(t, 16), name, prefix, int(n)) for t, name, prefix, n in rows]


def _size_rows() -> dict:
    rows = re.findall(r"^\| (key epoch|reset|key bundle|vault suite) \| ([^|]+?) \| ([\d,]+) \| ([\d,]+) \|$",
                      _section("## 6. Sizes"), re.M)
    return {name: (formula, int(low.replace(",", "")), int(high.replace(",", ""))) for name, formula, low, high in rows}


def _steps() -> list:
    """(number, name, text) for each reading step of section 8."""
    section = _section("## 8. Verifying, and the answer for each failure")
    items = re.findall(r"^(\d+)\. \*\*([a-z ]+)\*\*: (.+?)(?=^\d+\. \*\*|^\*\*|\Z)", section, re.M | re.S)
    return [(int(n), name, _flat(text)) for n, name, text in items]


def _result_rows() -> list:
    return re.findall(r"^\| `([a-z]+)` \| ([^|]+?) \| ([^|]+?) \|$",
                      _section("## 8. Verifying, and the answer for each failure"), re.M)


def _registry_rows() -> list:
    return re.findall(r"^\| `(0x[0-9a-f]{4})` \| `([^`]+)` \| `([^`]+)` \| (\w+) \| (.+?) \|$",
                      _section("## 10. Registry entries"), re.M)


def _contract_codes() -> set:
    return set(re.findall(r"^\| `([A-Z_]+)` \|", _section("## 3. The codes", CONTRACT.read_text(encoding="utf-8")),
                          re.M))


def _example() -> dict:
    block = re.search(r"```text\n(.*?)```", _section("## 7. Example"), re.S).group(1)
    out, last = {}, None
    for line in block.splitlines():
        if line.startswith(" ") and last is not None:
            out[last] += line.strip()
            continue
        name, value = line[:18].strip(), line[18:].strip()
        assert name and value, line
        out[name], last = value, name
    return out


def _field(value: bytes) -> bytes:
    return struct.pack(">H", len(value)) + value


def _fixed_bytes(encoding: str) -> int:
    return 2 + ENCODINGS[encoding]


# --------------------------------------------------------------------------------------------------------------
# The registry
# --------------------------------------------------------------------------------------------------------------


def test_the_tables_are_read():
    assert len(_header_rows()) == 4 and len(_encoding_rows()) == len(ENCODINGS)
    assert len(_field_rows("### 3.3 The signer block")) == 3
    for _name, _prefix, heading, fields in TYPES.values():
        assert len(_field_rows("### " + heading)) == len(fields), heading
    assert len(_prefix_rows()) == 4 and len(_size_rows()) == 4
    assert len(_steps()) == 10 and len(_result_rows()) == 3 and len(_registry_rows()) == 1
    assert len(_example()) == 14


def test_the_signature_suite_exists_and_is_reserved_with_nothing_to_act_on():
    ((suite_id, name, kind, status, _used),) = _registry_rows()
    suite = REGISTRY.by_id(suite_id)
    assert (suite_id, name, kind, status) == (SUITE, SUITE_NAME, "signature", "reserved")
    assert (suite.name, suite.kind, suite.status) == (name, kind, status) and not suite.usable
    assert suite.label is None and suite.label_field is None and suite.key_suite is None
    assert not suite.params and suite.body is None and suite.source == ()
    assert [(c.role, c.alg, c.spec) for c in suite.components] == [
        ("signature", "ECDSA P-384 with SHA-384", "FIPS 186-5")]


def test_every_suite_id_and_name_the_document_mentions_is_in_the_registry():
    text = _doc()
    ids = set(re.findall(r"`(0x[0-9a-f]{4})`", text)) - NEVER
    names = set(re.findall(r"`(dv-[a-z0-9-]+)`", text))
    assert SUITE in ids and SUITE_NAME in names
    for suite_id in ids:
        REGISTRY.by_id(suite_id)
    for name in names:
        REGISTRY.by_name(name)
    assert REGISTRY.by_id("0x0711").name == "dv-keycheck-dek-v1"


def test_the_other_signature_suites_and_the_other_kinds_are_the_ones_the_document_names():
    """Section 10: the other signature suites are 0x0c02 to 0x0c06; passkeys and providers' tokens are of other
    kinds, from 0x0c11 and 0x0c21."""
    signature = sorted(s.id for s in REGISTRY.suites if s.kind == "signature")
    assert signature == ["0x0c01", "0x0c02", "0x0c03", "0x0c04", "0x0c05", "0x0c06"]
    assert all(s.status == "reserved" for s in REGISTRY.suites if s.kind == "signature")
    passkey = sorted(s.id for s in REGISTRY.suites if s.kind == "passkey-signature")
    oidc = sorted(s.id for s in REGISTRY.suites if s.kind == "oidc-signature")
    assert passkey and passkey[0] == "0x0c11" and oidc and oidc[0] == "0x0c21"
    text = _flat(_section("## 10. Registry entries"))
    assert "(`0x0c02` to `0x0c06`)" in text and "(`0x0c11` and on)" in text and "(`0x0c21` and on)" in text


def test_the_kinds_the_rules_name_are_registry_kinds():
    kinds = {k.name for k in REGISTRY.kinds}
    named = set(re.findall(r"kinds? `([a-z-]+)`(?: or `([a-z-]+)`)?", _doc()))
    assert {k for pair in named for k in pair if k} == {"key", "signature"} <= kinds
    assert "of a `wrap-` kind" in _flat(_section("### 5.1 Key epoch (`0x01`)"))
    assert [k for k in kinds if k.startswith("wrap-")] and REGISTRY.by_id("0x0711").kind == "key-check"


# --------------------------------------------------------------------------------------------------------------
# The bytes and the prefixes
# --------------------------------------------------------------------------------------------------------------


def test_the_header_is_magic_version_type_and_suite():
    rows = _header_rows()
    assert [(int(o), int(n), f) for o, n, f, _v in rows] == [(0, 4, "magic"), (4, 1, "version"), (5, 1, "type"),
                                                                (6, 2, "suite")]
    assert sum(int(n) for _o, n, _f, _v in rows) == HEADER_BYTES
    assert f"`{MAGIC.decode()}`" in rows[0][3] and MAGIC.hex(" ") in rows[0][3]
    assert rows[1][3] == "`0x01`" and f"`{SUITE}`" in rows[3][3]
    for type_byte, (name, _prefix, _heading, _fields) in TYPES.items():
        assert f"`0x{type_byte:02x}` {name}" in rows[2][3]


def test_the_encodings_have_the_sizes_this_format_uses():
    rows = _encoding_rows()
    assert set(rows) == set(ENCODINGS)
    for name, size in ENCODINGS.items():
        if size is not None:
            assert int(rows[name]) == size, name


def test_the_prefixes_keep_the_rules():
    rows = _prefix_rows()
    assert [(t, n, p) for t, n, p, _b in rows] == [(t, v[0], v[1]) for t, v in TYPES.items()]
    prefixes = [p for _t, _n, p, _b in rows]
    for _t, _n, prefix, size in rows:
        raw = prefix.encode("ascii")
        assert len(raw) == size and b"\x00" not in raw
        assert re.fullmatch(r"dockvault-[a-z]+(?:-[a-z]+)* v1", prefix), prefix
    assert len(set(prefixes)) == len(prefixes)
    for a in prefixes:
        for b in prefixes:
            assert a == b or not b.startswith(a), (a, b)


def test_no_prefix_is_used_anywhere_else():
    """Section 4: none is the label of any other use of a key. No other document and no application file names
    one."""
    prefixes = [p for _t, _n, p, _b in _prefix_rows()]
    others = [p for p in (ROOT / "docs").rglob("*.md") if p != DOC]
    others += [p for p in (ROOT / "app").rglob("*.py")] + [p for p in (ROOT / "static" / "js").rglob("*.js")]
    for path in others:
        text = path.read_text(encoding="utf-8", errors="replace")
        for prefix in prefixes:
            assert prefix not in text, (prefix, path)
        assert "DVST" not in text or path.suffix == ".md", path


def test_the_message_is_built_from_the_expected_type():
    text = _flat(_section("## 4. The message and the prefixes"))
    assert "message = prefix (of the type) || 0x00 || header || signer block || fields" in _section(
        "## 4. The message and the prefixes")
    assert "digest = SHA-384(message)" in text
    assert "builds the message from the type it **expects**, never from the header's type byte" in text


# --------------------------------------------------------------------------------------------------------------
# The fields and the sizes
# --------------------------------------------------------------------------------------------------------------


def test_the_signer_block_and_each_type_have_the_fields_of_the_format():
    assert [(f, e) for f, e, _h in _field_rows("### 3.3 The signer block")] == SIGNER
    for _name, _prefix, heading, fields in TYPES.values():
        assert [(f, e) for f, e, _h in _field_rows("### " + heading)] == fields, heading


def test_each_list_states_its_bounds_and_entry_size():
    for (type_byte, field), (fewest, most, size, parts) in LISTS.items():
        heading = "### " + TYPES[type_byte][2]
        (holds,) = [h for f, _e, h in _field_rows(heading) if f == field]
        m = re.match(r"(\d+) to (\d+) entries of (\d+) bytes", holds)
        assert m and tuple(int(x) for x in m.groups()) == (fewest, most, size), (heading, field)
        assert sum(ENCODINGS[p] for p in parts) == size


def _bytes_of(type_byte: int, counts: dict) -> int:
    total = HEADER_BYTES + sum(_fixed_bytes(e) for _f, e in SIGNER) + SIGNATURE_BYTES
    for field, encoding in TYPES[type_byte][3]:
        if encoding == "list":
            _fewest, _most, size, _parts = LISTS[(type_byte, field)]
            total += 2 + size * counts[field]
        else:
            total += _fixed_bytes(encoding)
    return total


def test_the_sizes_are_recomputed_from_the_tables():
    rows = _size_rows()
    signer = sum(_fixed_bytes(e) for _f, e in SIGNER)
    assert "the signer block 94" in _flat(_section("## 6. Sizes")) and signer == 94
    for type_byte, (name, _prefix, _heading, fields) in TYPES.items():
        formula, low, high = rows[name]
        lists = [f for f, e in fields if e == "list"]
        least = {f: LISTS[(type_byte, f)][0] for f in lists}
        most = {f: LISTS[(type_byte, f)][1] for f in lists}
        assert (low, high) == (_bytes_of(type_byte, least), _bytes_of(type_byte, most)), name
        if not lists:
            assert formula == str(low), name
            continue
        base = _bytes_of(type_byte, {f: 0 for f in lists})
        terms = " + ".join(f"{LISTS[(type_byte, f)][2]} x {f.replace('_', ' ')}" for f in lists)
        assert formula == f"{base} + {terms}", name
        assert high < CEILING


def test_the_ceiling_is_the_one_the_steps_use():
    assert "**65,536 bytes**" in _section("## 6. Sizes")
    (size_step,) = [text for _n, name, text in _steps() if name == "size"]
    assert f"more than {CEILING:,} bytes: `malformed`" in size_step


# --------------------------------------------------------------------------------------------------------------
# The example
# --------------------------------------------------------------------------------------------------------------


def _example_message() -> tuple:
    ex = _example()
    type_byte = int(ex["type"].split()[0], 16)
    assert TYPES[type_byte][0] == ex["type"].split(" ", 1)[1] == "vault suite"
    header = MAGIC + bytes([1, type_byte]) + struct.pack(">H", int(ex["suite"], 16))
    point = bytes.fromhex(ex["signer key"])
    unsigned = header + b"".join(_field(v) for v in (
        ex["signer id"].encode("ascii"),
        struct.pack(">I", int(ex["signer generation"])),
        hashlib.sha384(point).digest(),
        ex["vault id"].encode("ascii"),
        b"".join(struct.pack(">H", int(suite, 16)) for suite in ex["key suites"].split(", ")),
        struct.pack(">I", int(ex["sequence"])),
    ))
    prefix = TYPES[type_byte][1].encode("ascii")
    return ex, header, point, unsigned, prefix + b"\x00" + unsigned


def _verifies(point: bytes, message: bytes, signature: bytes, algorithm=hashes.SHA384) -> bool:
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point)
    r, s = int.from_bytes(signature[:48], "big"), int.from_bytes(signature[48:], "big")
    try:
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(algorithm()))
    except InvalidSignature:
        return False
    return True


def test_the_example_is_recomputed_from_the_rules():
    ex, header, point, unsigned, message = _example_message()
    signature = bytes.fromhex(ex["signature (hex)"])
    assert ex["header (hex)"] == header.hex()
    assert ex["unsigned (hex)"] == unsigned.hex()
    suites = len(ex["key suites"].split(", "))
    assert int(ex["statement bytes"]) == len(unsigned) + len(signature) == _bytes_of(0x04, {"key_suites": suites})
    assert int(ex["message bytes"]) == len(message)
    assert ex["digest"] == hashlib.sha384(message).hexdigest()
    assert len(signature) == SIGNATURE_BYTES and len(point) == 97 and point[0] == 4


def test_the_example_signature_verifies_over_the_prefixed_message_with_sha384():
    ex, _header, point, _unsigned, message = _example_message()
    signature = bytes.fromhex(ex["signature (hex)"])
    r, s = int.from_bytes(signature[:48], "big"), int.from_bytes(signature[48:], "big")
    assert 1 <= r < P384_N and 1 <= s <= P384_N // 2
    assert _verifies(point, message, signature)


def test_the_example_signature_does_not_verify_without_the_prefix_under_another_or_with_sha256():
    ex, _header, point, unsigned, message = _example_message()
    signature = bytes.fromhex(ex["signature (hex)"])
    assert not _verifies(point, unsigned, signature)
    assert not _verifies(point, TYPES[0x04][1].encode("ascii") + unsigned, signature)
    for type_byte, (_name, prefix, _heading, _fields) in TYPES.items():
        if type_byte != 0x04:
            assert not _verifies(point, prefix.encode("ascii") + b"\x00" + unsigned, signature)
    assert not _verifies(point, message, signature, hashes.SHA256)
    high = signature[:48] + (P384_N - int.from_bytes(signature[48:], "big")).to_bytes(48, "big")
    assert _verifies(point, message, high), "the upper-half s is valid ECDSA, which is why the format refuses it"


# --------------------------------------------------------------------------------------------------------------
# Reading, and the answers under the contract
# --------------------------------------------------------------------------------------------------------------


def test_the_reading_steps_are_in_order():
    steps = _steps()
    assert [n for n, _name, _text in steps] == list(range(1, 11))
    assert [name for _n, name, _text in steps] == STEPS


def test_each_step_answers_with_a_reason_or_unsupported_and_only_version_and_suite_say_unsupported():
    for _n, name, text in _steps():
        answers = set(re.findall(r"`([a-z-]+)`", text)) - {"signature"}
        assert answers and answers <= REASONS | {"unsupported"}, name
        assert ("unsupported" in answers) == (name in ("version", "suite")), name
    reasons = set()
    for _n, _name, text in _steps():
        reasons |= set(re.findall(r"`([a-z-]+)`", text)) & REASONS
    assert reasons == REASONS


def test_a_later_version_is_unsupported_at_any_length_before_the_size_and_the_fields():
    steps = {name: (n, text) for n, name, text in _steps()}
    assert steps["version"][0] < steps["size"][0] < steps["fields"][0]
    assert "above 1: `unsupported`, at any length and whatever follows" in steps["version"][1]
    assert steps["type"][0] < steps["fields"][0] and "Not the type the caller expects: `wrong-type`" in \
        steps["type"][1]
    assert steps["signer"][0] < steps["signature"][0] < steps["subject"][0]


def test_the_results_are_three_and_neither_failure_is_a_pass():
    rows = _result_rows()
    assert [r for r, _w, _d in rows] == RESULTS
    assert rows[1][1] == "step 2 or step 5"
    assert "not verified" in rows[1][2] and "not verified" in rows[2][2]
    text = _flat(_section("## 8. Verifying, and the answer for each failure"))
    assert "`unsupported` and `unverified` count as not verified" in text
    assert "never `unsupported`" in text


def test_the_operations_raise_only_codes_of_the_contract():
    codes = _contract_codes()
    assert {"CRYPTO_UNAVAILABLE", "INVALID_INPUT", "KEY_MISMATCH"} <= codes
    verify = _section("## 8. Verifying, and the answer for each failure")
    sign = _section("## 9. Signing")
    named_verify = set(re.findall(r"`([A-Z][A-Z_]+)`", verify))
    named_sign = set(re.findall(r"`([A-Z][A-Z_]+)`", sign))
    assert named_verify <= codes and named_sign <= codes
    assert {"CRYPTO_UNAVAILABLE", "INVALID_INPUT", "CRYPTO_OPERATION_FAILED"} == named_verify
    assert {"INVALID_INPUT", "KEY_UNUSABLE", "KEY_MISMATCH", "CRYPTO_OPERATION_FAILED"} == named_sign
    assert not any(code.endswith(("_UNSUPPORTED", "_INVALID")) for code in named_verify | named_sign)
    assert "`verifyKeyLineageTag` answers false rather than raising" in _flat(verify)
    assert "| `verifyKeyLineageTag`, `teamPrivateKeyMatchesPublic` | nothing: each answers false" in \
        CONTRACT.read_text(encoding="utf-8")


# --------------------------------------------------------------------------------------------------------------
# The documents around it, and the application
# --------------------------------------------------------------------------------------------------------------


def test_the_envelope_names_this_document_for_the_signing_key_record():
    records = _section("### 3.6 Key records", ENVELOPE.read_text(encoding="utf-8"))
    (row,) = [line for line in records.splitlines() if line.startswith(f"| `{SUITE}` `{SUITE_NAME}` |")]
    assert "PKCS#8 (DER) P-384 signing key" in row
    assert f"The signing key and its generation are those of `{SPEC}`, section 2." in _flat(records)
    assert "PKCS#8 (DER) encoding of the P-384 private key" in _flat(_section("## 2. The signing key"))


def test_nothing_in_the_application_signs_or_verifies_a_statement():
    for path in [*(ROOT / "app").rglob("*.py"), *(ROOT / "static" / "js").rglob("*.js")]:
        text = path.read_text(encoding="utf-8", errors="replace")
        assert "signed_statements" not in text and "signed-statements" not in text, path
        assert b"DVST".hex() not in text, path
