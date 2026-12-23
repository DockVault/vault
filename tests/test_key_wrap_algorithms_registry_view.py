"""key_wrap_algorithms is a view of the suite registry, and it answers exactly as it did before.

The labels in this module are filters in queries that delete rows: the stale-key prune and the check
that a removed member's team key is rotated. Narrowing a set by accident makes rows invisible to
revocation; widening it makes one kind's floor apply to another kind's rows. So the module's whole
public surface is pinned here as literals: every constant, every set, the written labels, and the
answers of classify() and the three predicates over every label and a set of values that are not
labels. These are the values the module had while it still spelled the labels out itself; becoming a
view of docs/crypto-suites.json must not move one of them.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import app.core.key_wrap_algorithms as kwa
from app.core import crypto_suites

pytestmark = pytest.mark.unit

LABELS = {
    "DIRECT_DEK_ALGO_V1": "ECDH-P384-AES-KW",
    "TEAMPRIV_ALGO_V1": "ECDH-P384-AES-GCM-TEAMPRIV",
    "DIRECT_DEK_ALGO_LEGACY": "ECDH-AES-256-GCM",
    "DIRECT_DEK_ALGO_V2": "ECDH-P384-AES-GCM-DIRECT-V2",
    "TEAMPRIV_ALGO_V2": "ECDH-P384-AES-GCM-TEAMPRIV-V2",
    "NAME_INDEX_ALGO_V2": "ECDH-P384-AES-GCM-NAMEIDX-V2",
    "DIRECT_DEK_ALGO": "ECDH-P384-AES-GCM-DIRECT-V2",
    "TEAMPRIV_ALGO": "ECDH-P384-AES-GCM-TEAMPRIV-V2",
    "NAME_INDEX_ALGO": "ECDH-P384-AES-GCM-NAMEIDX-V2",
    # A member row with no version-2 wrap keeps the label of its kind that says so (added in 0.41.0).
    "DIRECT_DEK_ALGO_NONE": "NO-V2-WRAP-DIRECT",
    "TEAMPRIV_ALGO_NONE": "NO-V2-WRAP-TEAMPRIV",
    "NAME_INDEX_ALGO_NONE": "NO-V2-WRAP-NAMEIDX",
}

SETS = {
    "DIRECT_DEK_ALGOS": {"ECDH-AES-256-GCM", "ECDH-P384-AES-KW", "ECDH-P384-AES-GCM-DIRECT-V2", "NO-V2-WRAP-DIRECT"},
    "TEAMPRIV_ALGOS": {"ECDH-P384-AES-GCM-TEAMPRIV", "ECDH-P384-AES-GCM-TEAMPRIV-V2", "NO-V2-WRAP-TEAMPRIV"},
    "NAME_INDEX_ALGOS": {"ECDH-P384-AES-GCM-NAMEIDX-V2", "NO-V2-WRAP-NAMEIDX"},
    "ALL_KNOWN_ALGOS": {"ECDH-AES-256-GCM", "ECDH-P384-AES-KW", "ECDH-P384-AES-GCM-DIRECT-V2",
                        "ECDH-P384-AES-GCM-TEAMPRIV", "ECDH-P384-AES-GCM-TEAMPRIV-V2",
                        "ECDH-P384-AES-GCM-NAMEIDX-V2", "NO-V2-WRAP-DIRECT", "NO-V2-WRAP-TEAMPRIV",
                        "NO-V2-WRAP-NAMEIDX"},
}

FUNCTIONS = {"classify", "is_direct_dek", "is_teampriv", "is_name_index"}

# (classify, is_direct_dek, is_teampriv, is_name_index)
ANSWERS = {
    "ECDH-AES-256-GCM": ("direct", True, False, False),
    "ECDH-P384-AES-KW": ("direct", True, False, False),
    "ECDH-P384-AES-GCM-DIRECT-V2": ("direct", True, False, False),
    "ECDH-P384-AES-GCM-TEAMPRIV": ("teampriv", False, True, False),
    "ECDH-P384-AES-GCM-TEAMPRIV-V2": ("teampriv", False, True, False),
    "ECDH-P384-AES-GCM-NAMEIDX-V2": ("name_index", False, False, True),
    "NO-V2-WRAP-DIRECT": ("direct", True, False, False),
    "NO-V2-WRAP-TEAMPRIV": ("teampriv", False, True, False),
    "NO-V2-WRAP-NAMEIDX": ("name_index", False, False, True),
    # Not wrap labels of this build: each must stay unknown, not be guessed.
    "": (None, False, False, False),
    "ECDH-P384-SOMETHING-NOBODY-REGISTERED": (None, False, False, False),
    "ecdh-p384-aes-kw": (None, False, False, False),
    "ECDH-P384-AES-KW ": (None, False, False, False),
    # Labels of other kinds in the registry: a wrap query must never match them.
    "SECP384R1": (None, False, False, False),
    "zk2:": (None, False, False, False),
    "HS256": (None, False, False, False),
    "PBKDF2-SHA256": (None, False, False, False),
    None: (None, False, False, False),
    123: (None, False, False, False),
    b"ECDH-P384-AES-KW": (None, False, False, False),
    ("ECDH-P384-AES-KW",): (None, False, False, False),
}


def _answers(value):
    return (kwa.classify(value), kwa.is_direct_dek(value), kwa.is_teampriv(value), kwa.is_name_index(value))


def test_the_public_surface_is_exactly_what_it_was():
    public = {name for name in vars(kwa) if not name.startswith("_")}
    assert public == set(LABELS) | set(SETS) | FUNCTIONS


@pytest.mark.parametrize("name", sorted(LABELS))
def test_every_label_constant_keeps_its_value(name):
    value = getattr(kwa, name)
    assert type(value) is str
    assert value == LABELS[name]


@pytest.mark.parametrize("name", sorted(SETS))
def test_every_set_keeps_its_members_and_stays_a_frozenset(name):
    value = getattr(kwa, name)
    assert type(value) is frozenset
    assert value == SETS[name]


@pytest.mark.parametrize("value", list(ANSWERS), ids=repr)
def test_every_answer_is_what_it_was(value):
    assert _answers(value) == ANSWERS[value]


@pytest.mark.parametrize("value", [["ECDH-P384-AES-KW"], {}], ids=repr)
def test_an_unhashable_value_still_raises_as_it_did(value):
    """A membership test of an unhashable value raised TypeError, and callers may rely on it."""
    for fn in (kwa.classify, kwa.is_direct_dek, kwa.is_teampriv, kwa.is_name_index):
        with pytest.raises(TypeError):
            fn(value)


def test_the_answers_cover_every_label_the_module_accepts():
    assert set(kwa.ALL_KNOWN_ALGOS) <= set(ANSWERS)


V3_OF_KIND = {"wrap-direct": ("dv-wrap-direct-p384-gcm-v2", "dv-wrap-direct-mlkem1024-p384-v3"),
              "wrap-teampriv": ("dv-wrap-teampriv-p384-gcm-v2", "dv-wrap-teampriv-mlkem1024-p384-v3"),
              "wrap-index": ("dv-wrap-index-p384-gcm-v2", "dv-wrap-index-mlkem1024-p384-v3")}


@pytest.mark.parametrize("kind", sorted(V3_OF_KIND))
def test_a_version_3_suite_cannot_become_the_preferred_one_of_its_kind(kind):
    """The columns this module names hold version-2 labels, and a version-3 suite has none. Preferred beside the
    version-2 suite, the registry does not load; preferred in its place, this module does not import. The control is
    the registry as it is, which gives every constant."""
    data = json.loads((Path(__file__).resolve().parents[1] / "docs" / "crypto-suites.json").read_text(encoding="utf-8"))
    assert kwa._vocabulary(crypto_suites.parse_registry(data))["ALL_KNOWN_ALGOS"] == SETS["ALL_KNOWN_ALGOS"]
    suites = {s["name"]: s for s in data["suites"]}
    version_2, version_3 = V3_OF_KIND[kind]
    assert suites[version_3]["status"] == "allowed"
    suites[version_3]["status"] = "preferred"
    with pytest.raises(crypto_suites.RegistryError, match="all preferred"):
        crypto_suites.parse_registry(data)
    suites[version_2]["status"] = "allowed"
    with pytest.raises(RuntimeError, match=f"no single preferred {kind} suite with a label"):
        kwa._vocabulary(crypto_suites.parse_registry(data))
