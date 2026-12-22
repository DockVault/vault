"""The page's reader of version-3 key wraps gives the vectors' answers: static/js/ecc_crypto.js run in Node.

docs/design/vault-zk-hybrid-wrap-v3.md, section 11, gives the order of the reader's steps and the answer of each; the
vectors were made by the reference beside them, and by none of the page's code. Each error's operation ends in the
step that gave it, so a check that moved or went away shows even where a later one gives the same code. The same
file runs in the browser engines in tests/test_ui_crypto_engines.py.

Each of these turns a test here red (mutations of static/js/ecc_crypto.js):
  * open with any field of the context taken from the wrap, or left out;
  * hand a wrap of version 2 to the earlier reader;
  * answer a suite this build has with WRAP_UNSUPPORTED;
  * decode the wrap before its length is checked;
  * leave out the comparison of a team's keys with the ones the server lists, or of the classical key's encoding;
  * answer CRYPTO_UNAVAILABLE with WRAP_FAILED;
  * give the version-3 key where the two wraps of an epoch differ;
  * take a person's keys in the order given, or a person with one key.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from hybrid_wrap_v3_answers import answers

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

HARNESS = Path(__file__).parent / "js" / "hybrid_wrap_v3.js"


@pytest.fixture(scope="module")
def seen() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser module cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS)], capture_output=True, text=True, timeout=300, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


@pytest.fixture(scope="module")
def wanted() -> dict:
    return answers()


def test_the_vectors_are_there(wanted):
    kinds = {c["key"] is not None for c in wanted["opened"].values() if "key" in c}
    assert len(wanted["opened"]) >= 11 and len(wanted["refused"]) >= 71 and kinds == {True}
    steps = {answer.rsplit(".", 1)[1] for answer in wanted["refused"].values()}
    assert steps == {"own-key", "version", "purpose", "suite", "header-and-length", "kem-output", "context", "open",
                     "plaintext"}


@pytest.mark.parametrize("section", ["opened", "refused", "forms", "keys", "fingerprints", "without"])
def test_the_reader_gives_the_answers_of_the_vectors_and_the_document(seen, wanted, section):
    differ = {name: (seen[section].get(name), want) for name, want in wanted[section].items()
              if seen[section].get(name) != want}
    assert not differ
    assert set(seen[section]) == set(wanted[section])


def test_without_the_library_the_page_says_it_cannot_read_and_not_that_the_wrap_is_damaged(seen, wanted):
    """The package @dockvault/crypto holds the library, so this is a case of the page alone."""
    assert seen["no_library"] == wanted["no_library"]
    assert set(seen) == set(wanted)
