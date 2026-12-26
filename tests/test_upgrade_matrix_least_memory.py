"""The least memory each release says its container needs to sign people in (`least_memory_mib` in its entry of
docs/upgrade-matrix.json), and the code it must agree with.

`dockvault.py update` compares the number in the entry of the release it moves to with the limit of the container as
it runs, before it changes anything: so the number is the release's own, never one held by an older tool. The validator
requires it from the first release that carries it on, and refuses each way of writing it wrong; the entry of the
version in this tree, once it is there (the release commit adds it), equals what app/core/hash_slots.py counts: the
vault at rest, one password hash and what comes with it, without and with the SFTP server in the same container.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024 * 1024


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / ".github" / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


um = _load("upgrade_matrix_least_memory_under_test", "upgrade_matrix.py")


def _valid(version, least=None):
    """A minimal valid matrix whose newest release is ``version``, with ``least`` as its field (None: without)."""
    entry = {"released": "2026-01-02", "notes": "second", "support": {"eol": False, "secure": True}}
    if least is not None:
        entry["least_memory_mib"] = least
    return {
        "schema_version": 3, "about": "test fixture", "kinds": {"direct": "one step", "blocked": "do not"},
        "advisories": {},
        "versions": {"0.1.0": {"released": "2026-01-01", "notes": "first",
                               "support": {"eol": False, "secure": True}}, version: entry},
        "edges": [{"from": "0.1.0", "to": version, "kind": "direct", "reversible": True, "requires_backup": False}],
    }


def _validate(data):
    um.validate_matrix(data, released_ceiling=None)


def test_from_the_first_release_that_carries_it_the_field_is_required():
    first = um.LEAST_MEMORY_FROM
    assert first == "0.42.0"
    _validate(_valid(first, {"without_sftp": 284, "with_sftp": 398}))
    _validate(_valid("0.41.9"))                                  # a release before it may leave it out
    _validate(_valid("0.41.9", {"without_sftp": 284, "with_sftp": 398}))
    with pytest.raises(um.UpgradeMatrixError, match=r"versions\[0\.42\.0\] needs least_memory_mib"):
        _validate(_valid(first))
    with pytest.raises(um.UpgradeMatrixError, match=r"versions\[1\.0\.0\] needs least_memory_mib"):
        _validate(_valid("1.0.0"))


@pytest.mark.parametrize("least, expected", [
    ([284, 398], "must be an object"),
    ({"without_sftp": 284}, "with_sftp must be a whole number of MiB above zero"),
    ({"with_sftp": 398}, "without_sftp must be a whole number of MiB above zero"),
    ({"without_sftp": 284, "with_sftp": 398, "with_admin": 500}, "unknown key(s): with_admin"),
    ({"without_sftp": 0, "with_sftp": 398}, "without_sftp must be a whole number"),
    ({"without_sftp": -1, "with_sftp": 398}, "without_sftp must be a whole number"),
    ({"without_sftp": True, "with_sftp": 398}, "without_sftp must be a whole number"),
    ({"without_sftp": 284.0, "with_sftp": 398}, "without_sftp must be a whole number"),
    ({"without_sftp": "284", "with_sftp": 398}, "without_sftp must be a whole number"),
    ({"without_sftp": 399, "with_sftp": 398}, "with_sftp is less than without_sftp"),
])
def test_the_validator_refuses_the_field_written_wrong(least, expected):
    with pytest.raises(um.UpgradeMatrixError) as caught:
        _validate(_valid("0.42.0", least))
    assert expected in str(caught.value), caught.value


def test_the_committed_matrix_is_valid_with_it():
    _validate(json.loads((ROOT / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8")))


def _counted(monkeypatch, sftp):
    from app.core import hash_slots
    from app.core.sftp_versions import COMBINED_SFTP_ENV
    monkeypatch.setenv(COMBINED_SFTP_ENV, "on" if sftp else "off")
    return -(-hash_slots.least_to_sign_in() // MIB)


def test_the_entry_of_this_version_says_what_the_code_counts(monkeypatch):
    """The release commit adds this version's entry with the field; from then on it must be what the vault itself
    counts, in whole MiB rounded up. A version without the field is one from before LEAST_MEMORY_FROM (the validator
    refuses the field's absence from it on). mutation: a changed PER_HASH_BYTES, SFTP_AT_REST_BYTES or
    BESIDE_A_HASH_BYTES with the entry left as it was fails here once the entry is there."""
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    matrix = json.loads((ROOT / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8"))
    least = (matrix["versions"].get(version) or {}).get("least_memory_mib")
    if least is None:
        assert um._sort_key(version) < um._sort_key(um.LEAST_MEMORY_FROM), version
        return
    assert least == {"without_sftp": _counted(monkeypatch, False), "with_sftp": _counted(monkeypatch, True)}


def test_the_comparison_above_reads_both_shapes(monkeypatch):
    """Non-vacuity for the test above while this tree's version carries no field yet: what it would compare differs
    between the two shapes and is the vault's own sign-in floor, the one its start line warns below."""
    without, with_sftp = _counted(monkeypatch, False), _counted(monkeypatch, True)
    assert 0 < without < with_sftp
    from app.core import hash_slots
    monkeypatch.setenv("VAULT_COMBINED_SFTP", "on")
    assert hash_slots.least_to_sign_in() == (hash_slots.WEB_AT_REST_BYTES + hash_slots.SFTP_AT_REST_BYTES
                                             + hash_slots.PER_HASH_BYTES + hash_slots.BESIDE_A_HASH_BYTES)
    data = _valid("0.42.0", {"without_sftp": without, "with_sftp": with_sftp})
    _validate(copy.deepcopy(data))
