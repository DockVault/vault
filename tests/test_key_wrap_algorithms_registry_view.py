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

import pytest

import app.core.key_wrap_algorithms as kwa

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
}

SETS = {
    "DIRECT_DEK_ALGOS": {"ECDH-AES-256-GCM", "ECDH-P384-AES-KW", "ECDH-P384-AES-GCM-DIRECT-V2"},
    "TEAMPRIV_ALGOS": {"ECDH-P384-AES-GCM-TEAMPRIV", "ECDH-P384-AES-GCM-TEAMPRIV-V2"},
    "NAME_INDEX_ALGOS": {"ECDH-P384-AES-GCM-NAMEIDX-V2"},
    "ALL_KNOWN_ALGOS": {"ECDH-AES-256-GCM", "ECDH-P384-AES-KW", "ECDH-P384-AES-GCM-DIRECT-V2",
                        "ECDH-P384-AES-GCM-TEAMPRIV", "ECDH-P384-AES-GCM-TEAMPRIV-V2",
                        "ECDH-P384-AES-GCM-NAMEIDX-V2"},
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
