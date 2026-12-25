"""A version-2 file is read a record at a time, in any order, and nothing of it before it is proven whole.

A copy into another vault reads the file where it is, a part at a time, and may come back to an earlier part. Every
record proves itself and its place; that none is missing is proven by the last one alone. ``openContentV2`` therefore
opens the last record before it answers. Read here against the frozen files, so the reader is held to bytes that no
writer of today made.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "js" / "zk_content_v2_open.js"


@pytest.fixture(scope="module")
def read() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser side of this format must not be skipped"
    done = subprocess.run([node, str(HARNESS)], cwd=ROOT, capture_output=True, text=True, timeout=180)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


@pytest.mark.parametrize("name, records, size", [("empty", 1, 0), ("one-partial-chunk", 1, 100),
                                                 ("exact-multiple", 2, 8192), ("multi-chunk-partial-tail", 3, 9426)])
def test_every_record_of_a_frozen_file_is_what_was_sealed(read, name, records, size):
    assert read["files"][name] == {"records": records, "totalPlaintext": size, "provenFirst": True, "same": True}


def test_a_file_that_is_not_whole_or_not_this_one_is_refused_before_anything_is_handed_over(read):
    """Cut at the end of a record it would read well as a shorter file, but for its last record."""
    refused = read["refused"]
    for name in ("cut_to_two_records", "cut_in_the_last_record", "longer", "last_record_changed", "header_changed",
                 "another_file", "another_vault", "another_key"):
        assert refused[name] == "CONTENT_AUTH_FAILED", (name, refused)


def test_a_header_that_says_another_kind_of_file_is_refused(read):
    """No key and no seal covers these bytes as they arrived. Mutation: the header not compared: all three open."""
    for name in ("called_another_version", "called_another_purpose", "something_in_the_unused_bytes"):
        assert read["refused"][name] == "CONTENT_INVALID", (name, read["refused"])


def test_a_record_opens_only_whole_and_in_its_own_place(read):
    refused = read["refused"]
    assert refused["a_record_in_anothers_place"] == refused["a_record_changed"] == "CONTENT_AUTH_FAILED", refused
    assert refused["a_record_cut"] == "CONTENT_INVALID" and refused["no_record_of_that_number"] == "INVALID_INPUT"


def test_a_part_that_could_not_be_read_is_not_called_damage(read):
    """The connection was lost: whoever copies may try again, and must not be told that their file is broken."""
    assert read["refused"]["not_read"] == "TRANSPORT"
