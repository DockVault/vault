"""The hybrid key wraps of version 3: the document and the suite registry agree.

Specified by ``docs/design/vault-zk-hybrid-wrap-v3.md``. No build reads or writes the format yet: these hold the
document to the registry before one does. Every suite the document names exists, and the ones it specifies are
reserved and carry nothing to act on; every HPKE ``info`` label keeps the length rule; and the sizes and the worked
example are recomputed here from the rules the document states, so a change to one without the other fails.

Offline: only the standard library, the document and the registry (which imports only the standard library).
"""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path

import pytest

from app.core.crypto_suites import REGISTRY


pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "design" / "vault-zk-hybrid-wrap-v3.md"

HYBRID_KEY = "dv-key-mlkem1024-p384-cg"
WRAP_COMPONENTS = [("kem", "MLKEM1024-P384"), ("kdf", "HKDF-SHA384"), ("aead", "AES-256-GCM")]

# The sizes the document states, as the drafts and FIPS 203 fix them.
HEADER_BYTES = 8
MLKEM1024_CIPHERTEXT_BYTES = 1568
P384_POINT_BYTES = 97
ENC_BYTES = MLKEM1024_CIPHERTEXT_BYTES + P384_POINT_BYTES
TAG_BYTES = 16
NONCE_BYTES = 12
WRAP_CEILING = 8192
HASH_BYTES = hashlib.sha384().digest_size
MAX_INFO = 64
MAX_LABEL = MAX_INFO - 1 - HASH_BYTES
LABEL_GRAMMAR = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")

CONTEXT_FIELDS = [
    ("label", "1 to 15"), ("header", "8"), ("subject type", "1"), ("subject id", "36"), ("recipient type", "1"),
    ("recipient id", "36"), ("recipient key suite", "2"), ("recipient generation", "4"),
    ("recipient key hash", "48"), ("epoch", "4"),
]


def _doc() -> str:
    return DOC.read_text(encoding="utf-8")


def _section(heading: str) -> str:
    """One section, from its heading to the next heading of the same or a higher level."""
    text = _doc()
    start = text.index(heading + "\n")
    level = len(heading) - len(heading.lstrip("#"))
    rest = text[start + len(heading):]
    m = re.search(r"\n#{1,%d} " % level, rest)
    return text[start:start + len(heading) + (m.start() if m else len(rest))]


def _flat(text: str) -> str:
    return " ".join(text.split())


def _registry_rows() -> list:
    """(id, name, kind, purpose or None, label or None, epoch) for each row of the registry table."""
    rows = re.findall(r"^\| `(0x[0-9a-f]{4})` \| `([^`]+)` \| `([^`]+)` \| (`0x[0-9a-f]{2}`|none) "
                      r"\| (`[^`]+`|none) \| ([^|]+?) \|$", _section("## 12. Registry entries"), re.M)
    return [(i, n, k, None if p == "none" else int(p.strip("`"), 16), None if lab == "none" else lab.strip("`"), e)
            for i, n, k, p, lab, e in rows]


def _wrap_rows() -> list:
    return [row for row in _registry_rows() if row[2].startswith("wrap-")]


def _label_rows() -> list:
    """(label, bytes, info bytes, used by) for each row of the label table."""
    rows = re.findall(r"^\| `([^`]+)` \| (\d+) \| (\d+) \| (.+?) \|$", _section("### 5.1 Labels"), re.M)
    return [(label, int(n), int(info), used) for label, n, info, used in rows]


def _bytes(text: str) -> tuple:
    """'32' or '1 to 6,503' as (low, high)."""
    parts = [int(p.replace(",", "")) for p in text.split(" to ")]
    return parts[0], parts[-1]


def _size_rows() -> dict:
    rows = re.findall(r"^\| `(0x[0-9a-f]{4})` \| ([^|]+?) \| ([^|]+?) \|$", _section("## 9. Sizes"), re.M)
    return {suite: (_bytes(plain), _bytes(wrap)) for suite, plain, wrap in rows}


def _example() -> dict:
    block = re.search(r"```text\n(.*?)```", _section("### 5.3 Example"), re.S).group(1)
    out, last = {}, None
    for line in block.splitlines():
        if line.startswith(" ") and last is not None:
            out[last] += line.strip()
            continue
        name, value = re.fullmatch(r"(\S.*?\S) {2,}(\S.*)", line).groups()
        out[name], last = value, name
    return out


def _field(value: bytes) -> bytes:
    return struct.pack(">H", len(value)) + value


def _header(suite_id: int, purpose: int) -> bytes:
    return b"DVZ2" + bytes([3, purpose]) + struct.pack(">H", suite_id)


# --------------------------------------------------------------------------------------------------------------
# The registry
# --------------------------------------------------------------------------------------------------------------


def test_the_tables_are_read():
    assert len(_registry_rows()) == 6 and len(_wrap_rows()) == 5
    assert len(_label_rows()) == 7 and len(_size_rows()) == 5
    assert len(_example()) == 14


def test_every_suite_the_document_specifies_exists_with_the_fields_it_gives():
    """Read, and never chosen by status: a version-3 suite that became preferred would take the place of the
    version-2 suite whose label the server's columns still need."""
    assert "All six are `allowed`" in _flat(_section("## 12. Registry entries"))
    for suite_id, name, kind, purpose, label, _epoch in _registry_rows():
        suite = REGISTRY.by_id(suite_id)
        assert (suite.name, suite.kind, suite.status) == (name, kind, "allowed"), suite_id
        assert suite.label is None and suite.label_field is None, suite_id
        assert suite.source == ("static/js/ecc_crypto.js",), suite_id
        if kind == "key":
            assert suite.body is None
            assert dict(suite.params) == {"curve": "P-384", "seed_length": 32, "public_key_length": 1665}
        else:
            low, high = _size_rows()[suite_id][1]
            size = {"length": low} if low == high else {"min_length": low, "max_length": high}
            assert suite.body == "hpke", suite_id
            assert dict(suite.params) == {"version": 3, "purpose": purpose, "info_label": label, **size}, suite_id
    key = REGISTRY.by_name(HYBRID_KEY)
    assert key.kind == "key" and [(c.role, c.alg) for c in key.components] == [("kem", "MLKEM1024-P384")]
    assert any(row[1] == HYBRID_KEY for row in _registry_rows())


def test_every_wrap_names_the_hybrid_key_and_the_components_the_document_gives():
    assert "the components `kem` MLKEM1024-P384, `kdf` HKDF-SHA384 and `aead` AES-256-GCM" in \
        _flat(_section("## 12. Registry entries"))
    for suite_id, *_ in _wrap_rows():
        suite = REGISTRY.by_id(suite_id)
        assert suite.key_suite == HYBRID_KEY, suite_id
        assert [(c.role, c.alg) for c in suite.components] == WRAP_COMPONENTS, suite_id


def test_the_document_covers_every_wrap_to_the_hybrid_key():
    wraps = {s.id for s in REGISTRY.suites if s.key_suite == HYBRID_KEY and s.params.get("version") == 3}
    assert {row[0] for row in _wrap_rows()} == wraps


def test_every_suite_id_and_name_the_document_mentions_is_in_the_registry():
    text = _doc()
    ids = set(re.findall(r"`(0x0[0-9a-f]{3})`", text))
    names = set(re.findall(r"`(dv-[a-z0-9-]+)`", text)) - {row[0] for row in _label_rows()}
    assert ids >= {row[0] for row in _registry_rows()} and names
    for suite_id in ids:
        REGISTRY.by_id(suite_id)
    for name in names:
        REGISTRY.by_name(name)


def test_each_wrap_keeps_the_purpose_of_its_kind_in_version_2():
    version_2 = {s.kind: s.params["purpose"] for s in REGISTRY.suites
                 if s.kind.startswith("wrap-") and s.params.get("version") == 2}
    for suite_id, _name, kind, purpose, _label, _epoch in _wrap_rows():
        assert purpose == version_2[kind], suite_id
    listed = re.findall(r"^\| `(0x[0-9a-f]{2})` \| [a-z]", _section("## 4. The header"), re.M)
    assert sorted(int(p, 16) for p in listed) == sorted(row[3] for row in _wrap_rows())


# --------------------------------------------------------------------------------------------------------------
# The labels
# --------------------------------------------------------------------------------------------------------------


def test_every_label_keeps_the_length_rule():
    assert MAX_LABEL == 15
    flat = _flat(_section("## 5. The info"))
    assert f"The `info` is at most {MAX_INFO} bytes" in flat
    assert f"so a label may be at most {MAX_LABEL} bytes" in flat
    assert f"lowercase ASCII letters, digits and hyphens, 1 to {MAX_LABEL} bytes" in flat
    for label, length, info, _used in _label_rows():
        assert LABEL_GRAMMAR.fullmatch(label) and label.isascii(), label
        assert 1 <= len(label.encode("ascii")) <= MAX_LABEL, label
        assert length == len(label), label
        assert info == 1 + len(label) + HASH_BYTES <= MAX_INFO, label


def test_no_label_is_another_or_a_prefix_of_another_or_a_registry_name():
    labels = [row[0] for row in _label_rows()]
    assert len(set(labels)) == len(labels)
    for a in labels:
        for b in labels:
            assert a == b or not b.startswith(a), (a, b)
    taken = {s.name for s in REGISTRY.suites} | {s.label for s in REGISTRY.suites if s.label}
    assert not taken & set(labels)


def test_each_wrap_has_its_own_label_and_the_label_table_says_which():
    used = {row[0]: row[3] for row in _label_rows()}
    wraps = _wrap_rows()
    assert len({row[4] for row in wraps}) == len(wraps)
    for suite_id, _name, _kind, _purpose, label, _epoch in wraps:
        assert label in used and f"`{suite_id}`" in used[label], suite_id
    others = set(used) - {row[4] for row in wraps}
    assert others == {"dv-w3-pop", "dv-call-half"} and "`0x0705`" in used["dv-w3-pop"]
    # Not one of this document: the same HPKE to the same kind of key, so the label has to be another one.
    assert "`0x02d1`" in used["dv-call-half"]
    half = REGISTRY.by_id("0x02d1")
    assert (half.name, half.kind) == ("dv-call-half-mlkem1024-p384-v1", "call-half")
    pop = REGISTRY.by_id("0x0705")
    assert (pop.kind, pop.key_suite) == ("proof", HYBRID_KEY)
    assert [(c.role, c.alg) for c in pop.components] == [*WRAP_COMPONENTS, ("mac", "HMAC-SHA384")]


# --------------------------------------------------------------------------------------------------------------
# The context and the example
# --------------------------------------------------------------------------------------------------------------


def test_the_context_fields_are_in_the_order_the_example_uses():
    rows = re.findall(r"^\| (\d+) \| ([a-z ]+) \| ([0-9 to]+) \| ", _section("### 5.2 The context"), re.M)
    assert [(int(n), name, width) for n, name, width in rows] == \
        [(i + 1, name, width) for i, (name, width) in enumerate(CONTEXT_FIELDS)]


def test_the_example_is_recomputed_from_the_rules():
    ex = _example()
    suite_id, purpose = int(ex["suite"], 16), int(ex["purpose"], 16)
    assert (ex["suite"], ex["label"]) in {(row[0], row[4]) for row in _wrap_rows()}
    assert ex["public key"] == f"{ENC_BYTES} zero bytes"
    header = _header(suite_id, purpose)
    context = b"".join(_field(v) for v in (
        ex["label"].encode("ascii"),
        header,
        b"\x01", ex["vault id"].encode("ascii"),
        b"\x01", ex["member id"].encode("ascii"),
        struct.pack(">H", int(ex["key suite"], 16)),
        struct.pack(">I", int(ex["generation"])),
        hashlib.sha384(bytes(ENC_BYTES)).digest(),
        struct.pack(">I", int(ex["data-key epoch"])),
    ))
    digest = hashlib.sha384(context).digest()
    label = ex["label"].encode("ascii")
    info = bytes([len(label)]) + label + digest
    assert ex["header (hex)"] == header.hex()
    assert int(ex["context bytes"]) == len(context)
    assert ex["SHA-384(context)"] == digest.hex()
    assert int(ex["info bytes"]) == len(info) <= MAX_INFO
    assert ex["info (hex)"] == info.hex()


# --------------------------------------------------------------------------------------------------------------
# The sizes
# --------------------------------------------------------------------------------------------------------------


def test_the_key_and_kem_output_sizes_are_the_ones_the_sizes_use():
    flat = _flat(_section("## 2. The key type: `dv-key-mlkem1024-p384-cg` (`0x0102`)"))
    assert f"The public key is {ENC_BYTES:,} bytes:" in flat
    assert f"A KEM output (`enc`) is {ENC_BYTES:,} bytes:" in flat
    assert f"({MLKEM1024_CIPHERTEXT_BYTES:,} bytes)" in flat and f"({P384_POINT_BYTES} bytes, uncompressed" in flat


def test_the_sizes_are_header_kem_output_ciphertext_and_tag():
    sizes = _size_rows()
    assert set(sizes) == {row[0] for row in _wrap_rows()}
    for suite_id, ((plain_low, plain_high), (wrap_low, wrap_high)) in sizes.items():
        assert wrap_low == HEADER_BYTES + ENC_BYTES + plain_low + TAG_BYTES, suite_id
        assert wrap_high == HEADER_BYTES + ENC_BYTES + plain_high + TAG_BYTES <= WRAP_CEILING, suite_id
        if plain_low != plain_high:
            assert wrap_high == WRAP_CEILING, suite_id
        # The contract reads a data-key wrap of exactly 40 bytes as the legacy wrap, whatever it begins with.
        assert wrap_low > 40, suite_id
    assert sizes["0x0204"] == ((32, 32), (1721, 1721))
    flat = _flat(_doc())
    assert f"the whole wrap is never above {WRAP_CEILING:,} bytes" in flat
    body_b = HEADER_BYTES + ENC_BYTES + NONCE_BYTES + 32 + TAG_BYTES
    assert f"A 32-byte key then gives {body_b:,} bytes." in flat


def test_the_team_key_list_bounds_hold_the_hybrid_and_the_classical_record():
    hybrid = 2 + 4 + 4 + 32
    classical = 2 + 4 + 4 + 185
    (plain_low, plain_high), _wrap = _size_rows()["0x0223"]
    assert plain_low == hybrid + classical
    link_low = _size_rows()["0x0242"][0][0]
    assert link_low == 1 and _size_rows()["0x0242"][0][1] == plain_high
    flat = _flat(_section("## 8. Plaintexts"))
    assert "carry the link's token as UTF-8 text, 1 to 6,503 bytes" in flat
    assert "record = key_suite_id (2, big-endian) || generation (4, big-endian) || secret_length (4, big-endian)" \
        in flat
    assert "exactly one record of `dv-key-p384` (`0x0101`)" in flat
    assert "the `publicKey` field: 185 bytes" in flat
    assert f"the list is {plain_low} bytes at least" in flat


def test_the_classical_form_is_checked_at_read_and_says_which_exporters_were_run():
    """The reader requires the one PKCS#8 form whatever an exporter gives, and the document claims no exporter it
    did not run: Node and Chromium were, and Node keeps a key imported without its public key as it came. So the
    writer encodes the form itself."""
    flat = _flat(_section("## 8. Plaintexts"))
    assert "is malformed, whatever the writer's library exported" in flat
    assert "The form is checked when the record is read; the reader does not rely on what an exporter gives." in flat
    assert "in Node 22.23.4 and in Chromium 151" in flat
    assert "Node exports the key as it was imported, 80 bytes, which the reader refuses" in flat
    assert "a writer never seals what an exporter gave it" in flat
    assert "and encodes the record in this form itself" in flat
    assert "both give" not in flat


def test_the_drafts_are_named_by_revision_and_a_change_of_bytes_takes_new_suite_ids():
    flat = _flat(_section("## 12. Registry entries"))
    assert "`draft-irtf-cfrg-concrete-hybrid-kems` revision 04 and `draft-ietf-hpke-pq` revision 05" in flat
    assert "A later revision that changes a byte of either construction gets new suite ids, never the old ones" in flat
    assert "every release keeps reading them as long as any row names them" in flat
    assert "If the server's library moves to a revision that changes the bytes" in flat


def test_the_browsers_ml_kem_is_named_as_unaudited_and_no_more_is_claimed():
    flat = _flat(_section("## 14. What this does not prevent"))
    assert "has had no independent audit, and makes no promise to run in constant time" in flat
    assert "Decapsulation runs in the person's own browser, on their own seed" in flat
    assert "still holds if this code is wrong" not in _flat(_doc())


def test_the_published_vectors_left_out_are_named_with_their_reason():
    flat = _flat(_section("## 15. What was not settled, and what settled it"))
    assert "pass every one it can take. Left out, and why:" in flat
    for words in ("pyca loads an ML-KEM private key only from its seed, so the 45 ACVP cases",
                  "of Wycheproof's 269 encapsulation cases only the taking of the public key is tested",
                  "`exporter_secret`, its exports and its `ikmE` are not compared",
                  "Wycheproof's semi-expanded decapsulation file (9 cases) and ACVP's `tr1` set are not pinned"):
        assert words in flat, words
