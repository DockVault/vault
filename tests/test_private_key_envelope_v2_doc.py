"""The private-key envelope of version 2: the document, the suite registry and the shipped bounds agree.

Specified by ``docs/design/vault-private-key-envelope-v2.md``. The browser reads the format, and writes it
beside a post-quantum key: these hold the document to the registry and to the shipped reader's stated rules.
Every suite the document names exists with the kind and status it says, and the envelope suite is allowed with
its components unchanged and the parameters and source the document gives it; the reader's frozen floor and
ceiling are the numbers every table states; the bounds the document borrows from the shipped code are the
code's; and the sizes and the worked example are recomputed here from the rules the document states, so a change
to one without the other fails. ``tests/test_private_key_envelope_v2_vectors.py`` holds the reference and the
vectors to these, and ``tests/test_private_key_envelope_v2_reader.py`` the shipped reader to the vectors.

Offline: only the standard library, the document, the registry and the source text of three shipped files.
"""

from __future__ import annotations

import math
import re
from pathlib import Path

import pytest

from app.core.crypto_suites import REGISTRY


pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "design" / "vault-private-key-envelope-v2.md"
ERRORS_DOC = ROOT / "docs" / "design" / "vault-client-crypto-errors-v1.md"
V1_DOC = ROOT / "docs" / "design" / "vault-private-key-envelope-v1.md"
CRYPTO_JS = ROOT / "static" / "js" / "ecc_crypto.js"
APP_JS = ROOT / "static" / "js" / "app.js"
ECC_ROUTER = ROOT / "app" / "api" / "ecc_router.py"

ENVELOPE_SUITE = "0x0503"
ENVELOPE_COMPONENTS = [("kdf", "named by an envelope-kdf suite"), ("aead", "AES-256-GCM")]

# The numbers the document states. A change here is a change to the format.
READER_FLOOR = 600_000
READER_CEILING = 10_000_000
MAX_TEXT = 16_384
MAX_BINARY = 12_000
JSON_AROUND = len('{"v":2,"env":""}')
HEADER = 6
OUTER_HEAD = 4
PASSPHRASE_SLOT = 2 + 1 + 4 + 32 + 12 + 32 + 16
PRF_SLOT_FIXED = 2 + 2 + 32 + 12 + 32 + 16
RECORD_HEAD = 10
P384_PKCS8 = 185
HYBRID_SEED = 32
NONCE, TAG = 12, 16
MAX_PLAINTEXT = 8_192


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


def _number(text: str) -> int:
    return int(text.replace(",", ""))


def _registry_rows() -> list:
    """(id, name, kind, status) for each row of the registry table."""
    return re.findall(r"^\| `(0x[0-9a-f]{4})` \| `([^`]+)` \| `([^`]+)` \| (\w+) \| [^|]+ \|$",
                      _section("## 13. Registry entries"), re.M)


def _kdf_rows() -> list:
    """(id, name, status, cost, floor, ceiling) for each row of the key derivation table."""
    return re.findall(r"^\| `(0x[0-9a-f]{4})` \| `([^`]+)` \| (\w+) \| ([^|]+?) \| ([^|]+?) \| ([^|]+?) \|$",
                      _section("## 4. The key derivation and its bounds"), re.M)


def _record_rows() -> list:
    """(id, name) for each row of the key record table."""
    return re.findall(r"^\| `(0x[0-9a-f]{4})` `([^`]+)` \|", _section("### 3.6 Key records"), re.M)


def _steps(heading: str) -> list:
    """(step, answer) for each row of a reading table."""
    return [(int(s), a) for s, a in re.findall(r"^\| (\d+) \| [^|]+ \| `([A-Z_]+)` \|$", _section(heading), re.M)]


def _example() -> list:
    """(offset, length) for each line of the section 6 layout, and the end offset."""
    block = _section("## 6. Sizes, and an example").split("```text\n", 1)[1].split("```", 1)[0]
    rows = [line.split() for line in block.splitlines()[1:]]
    return [(int(r[0]), int(r[1])) for r in rows if len(r) > 1 and r[1].isdigit()], int(rows[-1][0])


def _text_length(binary: int) -> int:
    return JSON_AROUND + 4 * math.ceil(binary / 3)


def test_the_tables_are_read():
    assert len(_registry_rows()) == 7 and len(_kdf_rows()) == 3 and len(_record_rows()) == 3
    assert len(_steps("## 7. Reading, and the answer for each failure")) == 17
    assert len(_steps("## 10. Recovery kit, version 2")) == 6
    assert len(_example()[0]) == 13


def test_every_suite_the_document_names_exists_with_the_kind_and_status_it_says():
    for suite_id, name, kind, status in _registry_rows():
        suite = REGISTRY.by_id(suite_id)
        assert (suite.name, suite.kind, suite.status) == (name, kind, status), suite_id
    for suite_id, name in _record_rows():
        assert REGISTRY.by_id(suite_id).name == name and REGISTRY.by_id(suite_id).kind in ("key", "signature")
    for suite_id, name, status, *_ in _kdf_rows():
        suite = REGISTRY.by_id(suite_id)
        assert (suite.name, suite.kind, suite.status) == (name, "envelope-kdf", status), suite_id
    named = set(re.findall(r"`(dv-[a-z0-9-]+)`", _doc()))
    assert named == {row[1] for row in _registry_rows()}
    assert {s.id for s in REGISTRY.of_kind("envelope-kdf")} == {row[0] for row in _kdf_rows()}


def test_the_envelope_suite_is_allowed_with_its_components_unchanged_and_its_reader_bounds():
    """The release that ships the reader moves the suite to allowed and, in the same change, gives it the version
    and the frozen floor and ceiling as its parameters and the reader as its source; its components do not move,
    and the only envelope-kdf suite it reads is the one that was already in use."""
    suite = REGISTRY.by_id(ENVELOPE_SUITE)
    assert suite.name == "dv-envelope-v2" and suite.kind == "envelope"
    assert suite.status == "allowed" and suite.usable
    assert [(c.role, c.alg) for c in suite.components] == ENVELOPE_COMPONENTS
    assert dict(suite.params) == {"version": 2, "reader_floor": READER_FLOOR, "reader_ceiling": READER_CEILING}
    assert suite.source == ("static/js/ecc_crypto.js",) and suite.label is None
    assert [s.id for s in REGISTRY.of_kind("envelope-kdf") if s.usable] == ["0x0511"]
    text = _flat(_section("## 13. Registry entries"))
    assert "`kdf`, named by an envelope-kdf suite, and `aead`, AES-256-GCM" in text
    assert "The release that ships the reader moved `0x0503` to `allowed`" in text
    assert "It reads no envelope-kdf suite beyond `0x0511`, so no other status moved." in text
    status = _flat(DOC.read_text(encoding="utf-8").split("\n\n")[1])
    assert status.startswith("Status: **read, and written beside a post-quantum key.**") and "`allowed`" in status


def test_the_reader_floor_and_ceiling_are_frozen_in_every_place_the_document_states_them():
    for suite_id, _name, _status, cost, floor, ceiling in _kdf_rows():
        if suite_id == "0x0513":
            assert (cost, floor, ceiling) == ("not defined here", "none", "none")
            continue
        assert cost == "iterations, 4 bytes"
        assert (_number(floor), _number(ceiling)) == (READER_FLOOR, READER_CEILING), suite_id
        assert REGISTRY.by_id(suite_id).components[0].alg.startswith("PBKDF2-HMAC-SHA")
    floor = _flat(_section("### 4.1 The reader's floor and ceiling: frozen with this version"))
    assert "below **600,000** or above **10,000,000** iterations" in floor
    assert "**The floor is never raised.**" in floor and "**The floor is never lowered.**" in floor
    assert "no setting changes what a reader accepts." in floor
    reading = _flat(_section("## 7. Reading, and the answer for each failure"))
    assert "| 9 | the iterations are below 600,000 or above 10,000,000 | `WORK_FACTOR_REJECTED` |" in reading
    writer = _flat(_section("### 4.2 The writer's floor"))
    assert "starts at **600,000** iterations for both PBKDF2 suites" in writer
    assert "it never lowers it" in writer


def test_the_floor_is_what_the_preferred_key_derivation_writes_and_the_ceiling_is_version_1s():
    assert REGISTRY.by_id("0x0511").params["iterations"] == READER_FLOOR
    assert "at no fewer than 600,000 iterations" in REGISTRY.by_id("0x0512").summary
    js = CRYPTO_JS.read_text(encoding="utf-8")
    assert re.search(r"this\.PBKDF2_ITERATIONS = 600000;", js)
    assert re.search(r"this\.PRIV_ENVELOPE_MAX_ITER = 10000000;", js)
    assert "**Ceiling: `iter` must not exceed 10,000,000.**" in V1_DOC.read_text(encoding="utf-8")


def test_the_bounds_borrowed_from_the_shipped_code_are_the_codes():
    js = CRYPTO_JS.read_text(encoding="utf-8")
    assert re.search(r"this\.PRIV_ENVELOPE_MAX_SERIALIZED = 16384;", js)
    assert re.search(r"this\.RECOVERY_KIT_MAX_FILE = 65536;", js)
    assert re.search(r"this\.RECOVERY_KIT_MAX_FIELD = 4096;", js)
    assert re.search(r"this\.RECOVERY_KIT_TYPE = 'dockvault-zk-recovery-key';", js)
    assert re.search(r"^_MAX_ENVELOPE_BYTES = 16384$", ECC_ROUTER.read_text(encoding="utf-8"), re.M)
    bounds = _section("## 6. Sizes, and an example")
    assert "| the JSON text | at most 16,384 UTF-8 bytes |" in bounds
    kit = _flat(_section("## 10. Recovery kit, version 2"))
    assert "above **65,536 bytes before it is parsed**" in kit and "strings of at most 4,096 bytes" in kit
    assert '"type": "dockvault-zk-recovery-key", "version": 2' in kit


def test_the_decoded_bound_keeps_every_envelope_within_the_text_bound():
    assert _text_length(MAX_BINARY) <= MAX_TEXT
    assert "| the decoded `env` member | at most 12,000 bytes |" in _section("## 6. Sizes, and an example")
    assert NONCE + RECORD_HEAD + 1 + TAG == 39 and NONCE + MAX_PLAINTEXT + TAG == 8_220
    assert "so the body is 39 to 8,220 bytes" in _flat(_section("### 3.5 The body"))


def test_the_slot_sizes_are_recomputed_from_their_fields():
    slot = _flat(_section("### 3.3 The passphrase slot"))
    assert f"A PBKDF2 slot is {PASSPHRASE_SLOT} bytes long" in slot
    assert f"the value is exactly {PASSPHRASE_SLOT - 4} bytes plus the cost length" in slot
    sizes = _flat(_section("## 6. Sizes, and an example"))
    assert f"A passphrase slot is {PASSPHRASE_SLOT + OUTER_HEAD} bytes with its head" in sizes
    assert f"A PRF slot is {PRF_SLOT_FIXED + OUTER_HEAD} bytes plus its credential id" in sizes
    assert f"{RECORD_HEAD + P384_PKCS8} bytes for a P-384 key (its PKCS#8 encoding is {P384_PKCS8} bytes" in sizes
    assert f"and {RECORD_HEAD + HYBRID_SEED} for a hybrid seed" in sizes


def test_the_example_is_recomputed_from_the_rules():
    rows, end = _example()
    offset = 0
    for at, length in rows:
        assert at == offset
        offset += length
    assert offset == end == HEADER + OUTER_HEAD + PASSPHRASE_SLOT + NONCE + RECORD_HEAD + P384_PKCS8 + TAG
    assert f"Its text is {_text_length(end)} bytes." in _flat(_section("## 6. Sizes, and an example"))
    assert rows[4] == (8, 2) and "length 99" in _section("## 6. Sizes, and an example")


def test_the_largest_envelope_the_document_sizes_is_within_its_claim():
    eight_prf_slots = 8 * (OUTER_HEAD + PRF_SLOT_FIXED + 64)
    records = 2 * (RECORD_HEAD + P384_PKCS8) + RECORD_HEAD + HYBRID_SEED
    binary = HEADER + OUTER_HEAD + PASSPHRASE_SLOT + eight_prf_slots + NONCE + records + TAG
    assert binary < 1_900 and _text_length(binary) < 2_600
    assert "is under 1,900 bytes, and its text under 2,600" in _flat(_section("## 6. Sizes, and an example"))


def test_the_reading_order_names_only_the_contracts_codes_in_order():
    contract = ERRORS_DOC.read_text(encoding="utf-8")
    for heading, last in (("## 7. Reading, and the answer for each failure", 13),
                          ("## 10. Recovery kit, version 2", 6)):
        steps = _steps(heading)
        numbers = [s for s, _ in steps]
        assert numbers == sorted(numbers) and numbers[0] == 1 and numbers[-1] == last
        assert set(numbers) == set(range(1, last + 1))
        for _, answer in steps:
            assert f"`{answer}`" in contract, answer


def test_a_later_version_is_unsupported_before_any_member_is_read():
    steps = _steps("## 7. Reading, and the answer for each failure")
    assert steps[:3] == [(1, "ENVELOPE_INVALID"), (2, "ENVELOPE_INVALID"), (3, "ENVELOPE_UNSUPPORTED")]
    later = _flat(_section("## 11. Version 3 and above"))
    assert "an envelope whose `v` is an integer above 2 is `ENVELOPE_UNSUPPORTED`, at step 3" in later
    assert "a kit whose `version` is above 2 is `RECOVERY_KIT_UNSUPPORTED`" in later
    assert "It uses no word of damage" in later
    kit = _steps("## 10. Recovery kit, version 2")
    assert (4, "RECOVERY_KIT_UNSUPPORTED") in kit


def test_the_older_reader_table_is_what_the_shipped_reader_does():
    """The releases up to 0.37.0 judged a v member by version 1's rules; the shipped page is a version-2 reader that
    reads a kit of either version but restores only from a kit of version 1. The answers themselves are held to the
    vectors in tests/test_private_key_envelope_v2_reader.py; here, that the table and the code state the same."""
    table = _section("## 12. What an older reader does")
    assert "| a page of 0.11.0 to 0.37.0 | `ENVELOPE_INVALID` | `RECOVERY_KIT_UNSUPPORTED` |" in table
    assert "| a version-2 reader | reads it | reads it | `ENVELOPE_UNSUPPORTED` |" in table
    assert "The first version-2 reader reads a version-2 kit, but restores from none" in _flat(table)
    js = CRYPTO_JS.read_text(encoding="utf-8")
    assert "this.RECOVERY_KIT_VERSIONS = Object.freeze([1, 2]);" in js
    assert "if (kit.version !== 1) throw new Error(safeMessageForCode('RECOVERY_KIT_UNSUPPORTED', 'restore'));" in (
        APP_JS.read_text(encoding="utf-8"))


def test_kept_records_and_the_read_back_rule_are_stated():
    outer = _flat(_section("### 3.2 Outer records"))
    assert "is kept byte for byte, in place, by every rewrite" in outer
    records = _flat(_section("### 3.6 Key records"))
    assert "**kept byte for byte by every rewrite and never interpreted**" in records
    rewrite = _flat(_section("## 8. Writing and rewriting: what is kept"))
    for rule in ("keeps the envelope key", "copies every PRF slot and every outer record of a type it does not "
                 "know byte for byte, in place", "keeps every key record, byte for byte"):
        assert rule in rewrite
    back = _flat(_section("## 9. The read-back rule"))
    assert "An envelope is given up only after its successor has been read back." in back
    assert "never from a key it already holds" in back
