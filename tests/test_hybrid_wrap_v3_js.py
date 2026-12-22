"""The page's reader and writer of version-3 key wraps give the vectors' answers: static/js/ecc_crypto.js run in Node.

docs/design/vault-zk-hybrid-wrap-v3.md, section 11, gives the order of the reader's steps and the answer of each; the
vectors were made by the reference beside them, and by none of the page's code. Section 10 gives the writer's rules;
what it writes is opened by the page and by the reference. Each error's operation ends in the
step that gave it, so a check that moved or went away shows even where a later one gives the same code. The same
file runs in the browser engines in tests/test_ui_crypto_engines.py.

Each of these turns a test here red (mutations of static/js/ecc_crypto.js):
  * open with any field of the context taken from the wrap, or left out;
  * hand a wrap of version 2 to the earlier reader;
  * answer a suite this build has with WRAP_UNSUPPORTED;
  * decode the wrap before its length is checked;
  * take a second base64 spelling of a wrap;
  * leave out the comparison of a team's keys with the ones the server lists, or of the classical key's encoding;
  * answer CRYPTO_UNAVAILABLE with WRAP_FAILED;
  * give the version-3 key where the two wraps of an epoch differ;
  * take a person's keys in the order given, or a person with one key;
  * seal without the recipient's form checks, or send one's own wrap without reading it back;
  * seal a team's keys that are not the pairs of the public keys listed, or the classical key as the platform wrote it;
  * leave a secret of the way (the shared secret, a drawn number, a seed, a private key written out) as it was;
  * pass on a record of a key type this build does not know;
  * read a caller's seed, key, context or list after the first wait instead of copying it;
  * expand a key's seed after waiting for the agreement, or overwrite a secret only where the step ended well;
  * answer a challenge under a context that leaves out the person, the key, its number, the challenge or its expiry.
"""
import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

import hybrid_wrap_v3_reference as ref
import pq_registration_reference as registration
from hybrid_wrap_v3_answers import answers, not_opened_by_the_reference, possession

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

HARNESS = Path(__file__).parent / "js" / "hybrid_wrap_v3.js"


# A challenge the server's own library seals with fresh randomness, to a key made from a seed.
SEED, CHALLENGE = ref.named_hybrid_seed("a key just registered"), bytes(range(32))
WAITING = registration.PopContext(
    person_id="0d9c8b7a-1111-4222-8333-444455556666", component_id="1d9c8b7a-1111-4222-8333-444455556666",
    generation=3, public_key=ref.HybridKey.from_seed(SEED).public_key,
    challenge_id="2d9c8b7a-1111-4222-8333-444455556666", expiry=1_798_761_900)


def _fresh() -> str:
    sealed = registration.seal_challenge(WAITING, CHALLENGE)
    return json.dumps({"seed": SEED.hex(), "sealedChallenge": base64.b64encode(sealed).decode(),
                       "personId": WAITING.person_id, "componentId": WAITING.component_id,
                       "generation": WAITING.generation, "challengeId": WAITING.challenge_id,
                       "expiry": WAITING.expiry})


@pytest.fixture(scope="module")
def seen() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser module cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS), _fresh()], capture_output=True, text=True, timeout=300, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def _parts(section: dict) -> dict:
    """The writer's answers one by one, so that a difference shows by its name."""
    return {f"{part} / {name}": value for part, members in section.items()
            for name, value in (members.items() if isinstance(members, dict) else [("", members)])}


@pytest.fixture(scope="module")
def wanted() -> dict:
    return answers()


def test_the_vectors_are_there(wanted):
    kinds = {c["key"] is not None for c in wanted["opened"].values() if "key" in c}
    assert len(wanted["opened"]) >= 11 and len(wanted["refused"]) >= 71 and kinds == {True}
    steps = {answer.rsplit(".", 1)[1] for answer in wanted["refused"].values()}
    assert steps == {"own-key", "version", "purpose", "suite", "header-and-length", "kem-output", "context", "open",
                     "plaintext"}


@pytest.mark.parametrize("section", ["opened", "refused", "forms", "keys", "fingerprints", "without", "meanwhile"])
def test_the_reader_gives_the_answers_of_the_vectors_and_the_document(seen, wanted, section):
    differ = {name: (seen[section].get(name), want) for name, want in wanted[section].items()
              if seen[section].get(name) != want}
    assert not differ
    assert set(seen[section]) == set(wanted[section])


def test_the_writer_gives_its_answers_and_leaves_no_secret_behind(seen, wanted):
    got, want = _parts(seen["written"]), _parts(wanted["written"])
    assert {name: (got.get(name), value) for name, value in want.items() if got.get(name) != value} == {}
    assert set(got) == set(want)


def test_every_wrap_the_page_writes_is_opened_by_another_implementation(seen):
    """(mutations: leave the sender's point out of the combiner, change a label of HPKE, or seal with any field of the
    context left out, in the reader and the writer alike -> red here where the page still reads itself.)"""
    assert not_opened_by_the_reference(seen["sealed"]) == {}
    broken = {**seen["sealed"], "direct": seen["sealed"]["name-index key"]}
    assert set(not_opened_by_the_reference(broken)) == {f"direct, {at}, {second}" for at in (0, 1)
                                                        for second in (False, True)}


def test_the_page_proves_that_it_holds_a_hybrid_key_and_only_for_its_own_challenge(seen):
    """Section 5.4: the answer to a challenge the server sealed, for the vector and for a new one, and a refusal for
    a challenge that is for another person, key, number or time. No shared secret of it is left."""
    got = dict(seen["possession"])
    assert got.pop("fresh") == registration.pop_answer(CHALLENGE, WAITING).hex()
    assert got == possession()


def test_without_the_library_the_page_says_it_cannot_read_and_not_that_the_wrap_is_damaged(seen, wanted):
    """The package @dockvault/crypto holds the library, so this is a case of the page alone."""
    assert seen["no_library"] == wanted["no_library"]
    assert set(seen) == {*wanted, "sealed", "possession"}
