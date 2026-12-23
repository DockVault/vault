"""Make the pq-registration-v1 vectors with the test-only reference ``tests/pq_registration_reference.py``.

From the repository root:

    python tests/fixtures/crypto/tools/gen_pq_registration.py [--out DIR]

``docs/design/vault-zk-hybrid-wrap-v3.md`` (sections 5.4, 10, 10.1 and 11) and ``docs/design/vault-zk-key-proof-v1.md``
(sections 3.6 and 14) define what the vectors hold. This makes the two vector files of
``tests/fixtures/crypto/pq-registration-v1/`` and their manifest from fixed inputs, through the references: every
id, seed, challenge, KEM message and one-time scalar is fixed or derived from a name, so every byte is, and a second
run gives the same bytes. The only files it reads are committed vectors of other formats, whose wraps the store-path
refusals and the lineage tags carry: ``hybrid-wrap-v3/``, ``direct-wrap-v2/`` and ``team-wrap-v2/``.

A KEM output is made from fixed values: the ML-KEM-1024 ciphertext of a fixed 32-byte message (FIPS 203's
encapsulation, written out in the reference) and the point of a fixed one-time P-384 key. The reference's second
implementation computes every other byte from that output and the recipient's key.

Regenerate only for a change that is meant to change the vectors, and change the documents first.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace

import fixture_io as io
import hybrid_wrap_v3_reference as v3
import pq_registration_reference as pr
import zk_key_proof_reference as kp

FIXTURE = "pq-registration-v1"
VECTORS = "pq-registration-v1.json"
REFUSALS = "pq-registration-v1-refusals.json"

SCHEMA = "dockvault-crypto-vector-v1"
NOTICE = "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT"
FORMAT = "hybrid key registration and its store rules v1"
SPEC = ["docs/design/vault-zk-hybrid-wrap-v3.md", "docs/design/vault-zk-key-proof-v1.md"]
SOURCES = ["tests/pq_registration_reference.py", "tests/hybrid_wrap_v3_reference.py",
           "tests/zk_key_proof_reference.py"]

# The people, the components and the vault. Public test values.
PERSON = "4c7e9a1b-2d3f-4a5b-8c6d-7e8f9a0b1c2d"
OTHER_PERSON = "8f1e2d3c-4b5a-4968-a7b6-c5d4e3f2a1b0"
COMPONENT = "c0a1b2c3-d4e5-4f60-8172-8394a5b6c7d8"
SECOND_COMPONENT = "d1e2f3a4-b5c6-4d7e-8f90-a1b2c3d4e5f6"
OTHER_PERSONS_COMPONENT = "a9b8c7d6-e5f4-4a3b-9c2d-1e0f9a8b7c6d"
CHALLENGE_ID = "e2f3a4b5-c6d7-4e8f-9a0b-1c2d3e4f5a6b"
OTHER_CHALLENGE_ID = "f3a4b5c6-d7e8-4f9a-8b1c-2d3e4f5a6b7c"
UNKNOWN_CHALLENGE_ID = "0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e"
VAULT = "6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4b"
EXPIRY = 1798761600                     # 2027-01-01T00:00:00Z
GENERATION = 1

# The keys, each from a named 32-byte seed: the person's component, another key, and the vault's hybrid team key.
PERSON_KEY, OTHER_KEY, TEAM_KEY = "pq person", "pq other", "pq team"
TEAM_CLASSICAL = "pq team classical"

# Section 3.6's rotation of a hierarchical vault from epoch 3 to 4, whose team generation at 4 is 2.
PREV_EPOCH, NEXT_EPOCH, NEXT_TEAM_GENERATION = 3, 4, 2
EARLIER_EPOCH, CURRENT_EPOCH = 2, 3

POP_CASE = "proof of possession"
KEY_PROOF_CASE = "the identity proof of operation 0x07"
EARLIER_CASE = "a direct wrap of an earlier epoch"
V3_ONLY_CASE = "a lineage tag over an epoch wrapped only in version 3"
DUAL_CASE = "a lineage tag over an epoch that keeps its version-2 wrap"
ROTATION_CASE = "a lineage tag over the 0x0213 row of a version-3-only rotation"

# A version-3-only rotation of the hierarchical vault from epoch 4 (team generation 2, the team data-key wrap of
# the lineage cases above) to epoch 5, which starts team generation 3 with its own hybrid and classical team keys.
ROTATION_PREV_EPOCH, ROTATION_NEXT_EPOCH, ROTATION_GENERATION = NEXT_EPOCH, NEXT_EPOCH + 1, NEXT_TEAM_GENERATION + 1
ROTATION_TEAM_KEY, ROTATION_TEAM_CLASSICAL = "pq team generation 3", "pq team classical generation 3"

# The generation back-fill: the vault of hybrid-wrap-v3/, whose wraps the store-path rows carry. Generation 2 holds
# epoch 5 and generation 3 epoch 7; the person of the proof of possession manages the vault's keys.
WRAPS_V3 = "hybrid-wrap-v3/hybrid-wrap-v3.json"
WRAPS_V3_REFUSALS = "hybrid-wrap-v3/hybrid-wrap-v3-refusals.json"
BACKFILL_LIST = "team private key of an older generation, back-filled"
BACKFILL_TEAM = "team data key of an older generation, back-filled"
SEALED_TO_CURRENT = "an older epoch sealed to the current team key"
MEMBER_COMPONENT = "b7c8d9e0-f1a2-4b3c-8d4e-5f6a7b8c9d0e"
BACKFILL_EPOCHS = {5: 2, 7: 3}

DESCRIPTION = [
    "Registering a hybrid key and the rules around it. The proof of possession: the context of ten",
    "fields, the 58-byte info, the challenge sealed to the component's key (body A with no header,",
    "enc || ct) and the answer HMAC-SHA384(c, context). The identity proof of operation 0x07 for the",
    "same challenge id, its transcript and identity MAC. A direct wrap sealed for an earlier epoch, the",
    "way a back-filled wrap is. The lineage tag of a hierarchical rotation into an epoch that has only",
    "a 0x0213 wrap, which binds SHA-256 of that whole blob, and its control, an epoch that keeps its",
    "version-2 wrap. The lineage tag of a version-3-only rotation into an epoch that starts a new team",
    "generation: of the 0x0213 rows the server serves (base64), the tag binds SHA-256 of the decoded",
    "bytes of the new epoch's row at the new generation. Every key is made from a named 32-byte seed.",
    "A KEM output is the ML-KEM-1024 ciphertext of a fixed message and the point of a fixed one-time",
    "P-384 key; every other byte follows from it and the recipient's key. The identity proofs of",
    "operation 0x08 (account statements: a kit acknowledgement, the web-only choice, and two",
    "verification reports) and of operation 0x09 (wrap writes: the generation back-fill and a",
    "re-grant), each with the challenge row, the caller, the vault as the server reads it, the body",
    "bytes, the transcript, the MACs and the header (its parts, joined by dots). A wrap is named by",
    "its case in hybrid-wrap-v3/; the vault is the one of those cases. A generation back-fill writes",
    "both team components of a generation, each {generation, kind, public_key}: hybrid, and classical",
    "(the uncompressed P-384 point). A report's vault also names each generation's classical component",
    "and the key its version-2 rows open to (classical_key: a key of hybrid-wrap-v3/). The direct",
    "vault's cases: the earlier-files grant to a person with an active component (key rows and their",
    "direct wraps) and to a pending person (rows only), the re-grant that later gives the pending",
    "person the epochs of the recorded grant and of the share, and a report of a granted row. Their",
    "wraps are given whole (wraps); a vault's members are each person's active key rows by epoch.",
    "The body of operation 0x07 names the SHA-256 of the stored envelope that holds the seed",
    "(stored_envelope: its bytes are made from that name). Later cases: a failure report, a report",
    "once no version-2 value of the team key is left, a name-index row and its report (index_holders:",
    "each person's name-index key versions), and a link token's wrap and its report (links: each",
    "link's owner, kind and the SHA-256 of its stored wrap).",
]
REFUSALS_DESCRIPTION = [
    "What each check answers. pop-check: the server's check of a proof of possession, from the stored",
    "challenge row, the component rows, the request and the time; the expected answer is computed from",
    "the row's values, never the request's (answered_over is what the request's answer was made over).",
    "used_after is the row's used flag after the check. pop-open: the sealed challenge does not open.",
    "store-path: a version-2 store path given a wrap, decided by its header. wrap-epoch: a wrap read",
    "with another epoch in its context. lineage: a member's check of a lineage tag, where the wrap it",
    "binds comes from what the vault holds for the next epoch and never from the request.",
    "lineage-rotation: the same check after a version-3-only rotation, over the rows served. A",
    "store-path row of version 3: the server storing a team data-key or team private-key wrap of a",
    "hierarchical vault with the generation back-fill, from the vault's state and the write (the",
    "blob is a wrap of hybrid-wrap-v3/; only its header is read). count: whether a stored row counts.",
    "account-statement and wrap-write: a request to operation 0x08 or 0x09 (or, route 0x02, to",
    "share), as the changes from the case it is made from: the challenge row, the caller, the vault,",
    "the other vaults the server holds (other_vaults), the body and the time it gives replace the",
    "case's, and the header is its own. A stored row may give its state: created_by, verified_by",
    "(present when verified; null when that account is deleted), failed_by (each person whose failure",
    "report on it took effect, made through the holding its reporter has in the vault as given; it",
    "is open while they hold the row's key through that same holding), recorded_by (each",
    "person whose report was recorded with no effect) and closed (each report a manager closed, with",
    "the SHA-256 of the wrap it named); an account may give open_failure_reports. A hierarchical",
    "vault's version_2_team_epochs are the data-key epochs that keep a version-2 team data-key wrap;",
    "its retirement_epoch and v3_only_epoch, when given, are the columns of v3 section 16.2.",
    "link-open: a link token's wrap the owner's read-back does not open. second-holder: whether a",
    "stored row counts as verified at retirement; components: whether a generation's two components",
    "are confirmed; retirement: retirement's check of the rows. Their vault names component_writers.",
    "report-step: one report or close applied to a vault in order, each with its answer and the",
    "rows' state after it, or a change of who holds what (remove, add again with a key row,",
    "switch-off, retire-component, stop-managing). replacement: whether a write by writer may replace",
    "a stored row. lost-epoch: whether the store takes a team data-key row of the epoch given.",
    "registration-body: the server's reading of a 0x07 body against the SHA-256 of the stored",
    "envelope, once the identity MAC has passed. envelope-retire: operation 0x0A, an envelope",
    "replacement that retires components, checked against the SHA-256 of the stored envelope",
    "(stored_envelope_sha256); its transcript is 0x08's under the operation byte 0x0A. Its loss is",
    "what the server finds under its locks that giving up the key in use would lose, in the form of",
    "the body's lost_vaults.",
    "Notes. used (pop-check) is a row kept and marked used where the server deletes it, so that",
    "a second answer can be shown. A vault's verified list (store-path, wrap-write, replacement) names",
    "rows by kind, epoch, recipient and component that count as verified, whether or not they are among",
    "the vault's rows: a row the same write would replace, or a row the vault is said to have counted.",
    "A header without its identity MAC is malformed, as is a MAC in a place the operation does not use",
    "and a MAC not spelled in its one canonical way. WRAP_INVALID for a row whose header and wire name",
    "suites of different kinds is the answer of a build that reads all five version-3 suites; while",
    "they are reserved the answer is WRAP_UNSUPPORTED. Retirement answers the first precondition that",
    "fails, in the order of v3 section 16.1; the kit rule and the legal hold are not part of its answer.",
    "A report-step change may also be switch-on (a key row switched on again, its activation count",
    "raised) and new-component (a person's new active component after their earlier one was retired);",
    "a report's holding is the reporter's key row with its activation count and their component.",
    "protected-write: a wrap write by the vault's manager once the vault keeps no version-2 form, after",
    "the change it comes with (add: a share's key row; team-rotation: a team rotation or the owner's",
    "reset, with the new team key's P-384 scalar and each holder's new key row), decided against the",
    "vault that change leaves; each row's wrap is named by its case in hybrid-wrap-v3/ (writes_cases).",
    "A row of rows_after may be kept (kept: true): a direct or team private-key row kept when its person gave",
    "up the component it is sealed to. A report-step change may also be retire-old-epochs: a manager's",
    "retirement of old epochs once nothing uses an epoch below lowest_in_use; or write: a wrap write by",
    "writer, its body decided by write_decision and, when taken, stored with its classical components.",
    "loss-list: what person_id would lose by giving up their key in use, among vaults (lost_vaults, in the",
    "form of the 0x0A body: each vault by id, ascending, with its epochs or generations lost, ascending).",
    "leaving: the epochs (direct) or generations of vault that nobody who stays has opened once person_id",
    "leaves (unopened).",
    "demotion: the epochs (direct) or generations of vault that nobody who stays and may manage its keys has",
    "opened once person_id no longer may (unopened).",
    "passed-over: the holders of vault's current epoch (direct) or generation with no key in use, whom a rotation",
    "passes over and names in its answer (passed_over).",
]


def _key(name: str) -> v3.HybridKey:
    return v3.HybridKey.from_seed(v3.named_hybrid_seed(name))


def key_entry(name: str) -> dict:
    seed = v3.named_hybrid_seed(name)
    key = v3.HybridKey.from_seed(seed)
    return {"name": name, "seed": io.hexval(seed), "mlkem1024_seed": io.hexval(key.mlkem_seed),
            "p384_scalar": io.hexval(key.p384_scalar), "public_key": io.hexval(key.public_key),
            "public_key_sha384": io.hexval(hashlib.sha384(key.public_key).digest())}


def kem(name: str, public_key: bytes) -> tuple:
    """The fixed inputs of a KEM output, by name, and the output they give."""
    message = pr.named_bytes(name + " kem message", 32)
    scalar = pr.named_scalar(name + " one-time key")
    return {"message": io.hexval(message), "one_time_scalar": io.hexval(scalar)}, pr.kem_output(public_key,
                                                                                                 message, scalar)


def pop_context(**changes) -> pr.PopContext:
    values = {"person_id": PERSON, "component_id": COMPONENT, "generation": GENERATION,
              "public_key": _key(PERSON_KEY).public_key, "challenge_id": CHALLENGE_ID, "expiry": EXPIRY}
    values.update(changes)
    return pr.PopContext(**values)


def challenge() -> bytes:
    return pr.named_bytes("the challenge", pr.CHALLENGE_BYTES)


def pop_case() -> dict:
    ctx, key = pop_context(), _key(PERSON_KEY)
    inputs, out = kem(POP_CASE, key.public_key)
    derived = pr.derive_challenge_seal(key, ctx, challenge(), out["enc"])
    assert derived["shared_secret"] == out["shared_secret"]
    context = pr.pop_context(ctx)
    return {
        "name": POP_CASE, "kind": "pop", "proof_suite": "0x0705", "label": pr.POP_LABEL,
        "person_id": PERSON, "component_id": COMPONENT, "recipient_key": PERSON_KEY, "key_suite": "0x0102",
        "generation": GENERATION, "challenge_id": CHALLENGE_ID, "expiry": EXPIRY, "challenge": io.hexval(challenge()),
        "context_fields": [{"field": name, "hex": io.hexval(value)}
                           for (name, _), value in zip(pr.POP_CONTEXT_FIELDS, pr.pop_context_fields(ctx))],
        "context_bytes": io.hexval(context), "context_sha384": io.hexval(hashlib.sha384(context).digest()),
        "info": io.hexval(derived["info"]), "kem": inputs, "enc": io.hexval(out["enc"]),
        "ss_pq": io.hexval(derived["ss_pq"]), "ss_t": io.hexval(derived["ss_t"]),
        "shared_secret": io.hexval(derived["shared_secret"]), "aead_key": io.hexval(derived["key"]),
        "base_nonce": io.hexval(derived["base_nonce"]), "sealed_challenge_length": len(derived["sealed"]),
        "sealed_challenge": io.hexval(derived["sealed"]),
        "answer": io.hexval(pr.pop_answer(challenge(), ctx)),
    }


# The private-key envelope the server stores for the person, which holds the seed: fixed bytes from a name, of
# which the registration names only the SHA-256.
ENVELOPE_NAME = "the stored envelope that holds the seed"


def envelope_sha256(name: str = ENVELOPE_NAME) -> bytes:
    return hashlib.sha256(pr.named_bytes(name, 512)).digest()


def key_proof_case() -> dict:
    fixed = kp._FIXED
    identity = kp.private_from_scalar(fixed["identity_scalar_hex"])
    server = kp.private_from_scalar(fixed["server_scalar_hex"])
    public_key = _key(PERSON_KEY).public_key
    body = pr.registration_body(COMPONENT, CHALLENGE_ID, pr.pop_answer(challenge(), pop_context()),
                                envelope_sha256())
    values = {"challenge_id": CHALLENGE_ID, "nonce_b64": fixed["nonce_b64"], "user_id": PERSON,
              "component_id": COMPONENT, "key_suite": v3.KEY_SUITE_HYBRID, "generation": GENERATION,
              "identity_pem": kp.public_pem(identity), "public_key": public_key, "body": body}
    fields = pr.hybrid_key_transcript_fields(**values)
    transcript = pr.hybrid_key_transcript(**values)
    mac = kp.role_mac("identity", identity, kp.public_pem(server), transcript)
    return {
        "name": KEY_PROOF_CASE, "kind": "key-proof", "op": "0x07", "challenge_id": CHALLENGE_ID,
        "nonce_b64": fixed["nonce_b64"], "user_id": PERSON, "component_id": COMPONENT, "key_suite": "0x0102",
        "generation": GENERATION, "recipient_key": PERSON_KEY,
        "identity_scalar_hex": fixed["identity_scalar_hex"],
        "identity_public_point": io.hexval(kp.point(kp.public_pem(identity))),
        "server_scalar_hex": fixed["server_scalar_hex"],
        "server_public_point": io.hexval(kp.point(kp.public_pem(server))),
        "stored_envelope": ENVELOPE_NAME, "stored_envelope_sha256": io.hexval(envelope_sha256()),
        "body": io.hexval(body),
        "transcript_fields": [{"field": name, "hex": io.hexval(value)}
                              for (name, _), value in zip(pr.HYBRID_KEY_TRANSCRIPT_FIELDS, fields)],
        "transcript_sha256": io.hexval(transcript), "mac_identity_b64url": kp.b64url(mac),
        "header": pr.hybrid_key_proof_header(CHALLENGE_ID, mac),
    }


def wrap_case(name: str, kind: str, key_name: str, ctx: v3.Context, plaintext: bytes) -> dict:
    """A version-3 wrap sealed from a fixed KEM output, with every value between."""
    key, wrap = _key(key_name), v3.WRAPS[kind]
    inputs, out = kem(name, key.public_key)
    derived = v3.derive(kind, key, ctx, plaintext, out["enc"])
    assert derived["shared_secret"] == out["shared_secret"]
    context = v3.context_bytes(wrap, ctx, key.public_key)
    return {
        "kind": kind, "suite": f"0x{wrap.suite_id:04x}", "recipient_key": key_name,
        "context": {"subject_type": ctx.subject_type, "subject_id": ctx.subject_id,
                    "recipient_type": ctx.recipient_type, "recipient_id": ctx.recipient_id,
                    "recipient_key_suite": f"0x{ctx.recipient_key_suite:04x}",
                    "recipient_generation": ctx.recipient_generation, "epoch": ctx.epoch},
        "plaintext": io.hexval(plaintext), "header": io.hexval(v3.header(wrap.suite_id, wrap.purpose)),
        "context_bytes": io.hexval(context), "info": io.hexval(derived["info"]), "kem": inputs,
        "ss_pq": io.hexval(derived["ss_pq"]), "ss_t": io.hexval(derived["ss_t"]),
        "shared_secret": io.hexval(derived["shared_secret"]), "aead_key": io.hexval(derived["key"]),
        "base_nonce": io.hexval(derived["base_nonce"]), "wrap_length": len(derived["wrap"]),
        "wrap": io.hexval(derived["wrap"]),
    }


def earlier_case() -> dict:
    ctx = v3.Context("vault", VAULT, "user", PERSON, v3.KEY_SUITE_HYBRID, GENERATION, EARLIER_EPOCH)
    return {"name": EARLIER_CASE, "current_epoch": CURRENT_EPOCH,
            **wrap_case(EARLIER_CASE, "direct", PERSON_KEY, ctx,
                        pr.named_bytes(f"data key of epoch {EARLIER_EPOCH}", 32))}


def team_wrap() -> dict:
    ctx = v3.Context("vault", VAULT, "team", VAULT, v3.KEY_SUITE_HYBRID, NEXT_TEAM_GENERATION, NEXT_EPOCH)
    return wrap_case("the team data-key wrap of the next epoch", "team", TEAM_KEY, ctx,
                     bytes.fromhex(kp._FIXED["next_dek_hex"]))


def v2_team_wrap() -> bytes:
    """A version-2 team data-key wrap from the committed version-2 vectors, the one a tag may wrongly bind."""
    doc = io.load(io.CRYPTO / "team-wrap-v2" / "team-dek-v2-epoch-1.json")
    return base64.b64decode(doc["expected"]["wrapped_dek_b64"])


def classical_team_pem() -> str:
    return kp.public_pem(v3.p384_private(v3.named_p384_scalar(TEAM_CLASSICAL)))


def lineage_values() -> dict:
    return {"vault_id": VAULT, "prev_epoch": PREV_EPOCH, "next_team_epoch": NEXT_TEAM_GENERATION,
            "next_verifier_pem": classical_team_pem()}


def tag_over(bound: bytes) -> bytes:
    return pr.hierarchical_lineage_tag(bytes.fromhex(kp._FIXED["dek_hex"]), bound_wrap=bound, **lineage_values())


def lineage_case(name: str, v2_wrap) -> dict:
    team = team_wrap()
    epoch = pr.TeamEpoch(v2_wrap, io.hexjoin(team["wrap"]))
    bound = pr.lineage_bound_wrap(epoch)
    return {
        "name": name, "kind": "lineage", "mode": "hierarchical", "vault_id": VAULT, "prev_epoch": PREV_EPOCH,
        "prev_dek_hex": kp._FIXED["dek_hex"], "next_epoch": NEXT_EPOCH, "next_team_epoch": NEXT_TEAM_GENERATION,
        "classical_team_key": TEAM_CLASSICAL, "next_verifier_point": io.hexval(kp.point(classical_team_pem())),
        "next_epoch_holds": {"version_2_team_wrap": None if v2_wrap is None else io.hexval(v2_wrap),
                             "version_3_team_wrap": team},
        "bound_wrap_sha256": io.hexval(hashlib.sha256(bound).digest()),
        "lineage_tag_b64": base64.b64encode(tag_over(bound)).decode("ascii"),
    }


def rotation_team_wrap() -> dict:
    ctx = v3.Context("vault", VAULT, "team", VAULT, v3.KEY_SUITE_HYBRID, ROTATION_GENERATION, ROTATION_NEXT_EPOCH)
    return wrap_case("the team data-key wrap of a version-3-only rotation", "team", ROTATION_TEAM_KEY, ctx,
                     pr.named_bytes(f"data key of epoch {ROTATION_NEXT_EPOCH}", 32))


def b64_parts(text: str) -> list:
    """A row's blob as the server serves it, base64, written in parts of 64 characters read in order."""
    return [text[at:at + 64] for at in range(0, len(text), 64)]


def rotation_rows() -> list:
    """The 0x0213 rows the server serves for the rotation: the previous epoch's at its generation, and the new
    epoch's at the new generation."""
    return [pr.TeamWrapRow(NEXT_EPOCH, NEXT_TEAM_GENERATION, 0x0213, base64.b64encode(io.hexjoin(
                team_wrap()["wrap"])).decode("ascii")),
            pr.TeamWrapRow(ROTATION_NEXT_EPOCH, ROTATION_GENERATION, 0x0213, base64.b64encode(io.hexjoin(
                rotation_team_wrap()["wrap"])).decode("ascii"))]


def rotation_verifier_pem() -> str:
    return kp.public_pem(v3.p384_private(v3.named_p384_scalar(ROTATION_TEAM_CLASSICAL)))


def rotation_values(next_team_epoch: int = ROTATION_GENERATION) -> dict:
    return {"vault_id": VAULT, "prev_epoch": ROTATION_PREV_EPOCH, "next_team_epoch": next_team_epoch,
            "next_verifier_pem": rotation_verifier_pem()}


def rotation_tag(bound: bytes, next_team_epoch: int = ROTATION_GENERATION) -> bytes:
    # The data key of epoch 4 is the plaintext of the lineage cases' team data-key wrap.
    return pr.hierarchical_lineage_tag(bytes.fromhex(kp._FIXED["next_dek_hex"]), bound_wrap=bound,
                                       **rotation_values(next_team_epoch))


def rotation_v2_wraps() -> dict:
    """The version-2 team data-key wraps the vault still holds, by epoch: the previous epoch keeps one, the new
    epoch has none."""
    return {ROTATION_PREV_EPOCH: v2_team_wrap()}


def rotation_case() -> dict:
    rows = rotation_rows()
    bound = pr.rotation_team_wrap(rows, next_epoch=ROTATION_NEXT_EPOCH, next_generation=ROTATION_GENERATION)
    new = rotation_team_wrap()
    assert bound == io.hexjoin(new["wrap"])
    tag = rotation_tag(bound)
    assert pr.verify_rotation_lineage_tag(tag, bytes.fromhex(kp._FIXED["next_dek_hex"]), rows=rows,
                                          v2_team_wraps=rotation_v2_wraps(), **rotation_values())
    return {
        "name": ROTATION_CASE, "kind": "lineage-rotation", "mode": "hierarchical", "vault_id": VAULT,
        "prev_epoch": ROTATION_PREV_EPOCH, "prev_dek_hex": kp._FIXED["next_dek_hex"],
        "next_epoch": ROTATION_NEXT_EPOCH, "next_team_epoch": ROTATION_GENERATION,
        "classical_team_key": ROTATION_TEAM_CLASSICAL, "next_verifier_point": io.hexval(kp.point(
            rotation_verifier_pem())),
        "version_2_team_wraps": [{"epoch": e, "wrap": io.hexval(w)} for e, w in rotation_v2_wraps().items()],
        "team_rows": [{"epoch": r.epoch, "generation": r.generation, "suite": f"0x{r.suite_id:04x}",
                       "blob_b64": b64_parts(r.blob_b64)} for r in rows],
        "new_epoch_wrap": new,
        "bound_wrap_sha256": io.hexval(hashlib.sha256(bound).digest()),
        "lineage_tag_b64": base64.b64encode(tag).decode("ascii"),
    }


def cases() -> list:
    return [pop_case(), key_proof_case(), earlier_case(), lineage_case(V3_ONLY_CASE, None),
            lineage_case(DUAL_CASE, v2_team_wrap()), rotation_case(), *statement_cases(), *wrap_write_cases(),
            *direct_cases(), *report_cases(), *amendment_cases(), *components_first_cases(), *foundation_cases(),
            *envelope_retire_cases()]


# ----------------------------------------------------------------------------------------------------------------
# Refusals
# ----------------------------------------------------------------------------------------------------------------

def components() -> list:
    return [{"component_id": COMPONENT, "person_id": PERSON, "generation": GENERATION, "key": PERSON_KEY},
            {"component_id": SECOND_COMPONENT, "person_id": PERSON, "generation": 2, "key": OTHER_KEY},
            {"component_id": OTHER_PERSONS_COMPONENT, "person_id": OTHER_PERSON, "generation": 1,
             "key": OTHER_KEY}]


def _context_entry(ctx: pr.PopContext, key_name: str) -> dict:
    return {"person_id": ctx.person_id, "component_id": ctx.component_id, "generation": ctx.generation,
            "key": key_name, "challenge_id": ctx.challenge_id, "expiry": ctx.expiry}


def pop_check(name, answer, *, used=False, now=EXPIRY - 1, row=True, caller=PERSON, component=COMPONENT,
              challenge_id=CHALLENGE_ID, over=None, over_key=PERSON_KEY, changed=None,
              status="pending-pop") -> dict:
    """A refusal of the server's check: the row as stored, the request, the time, and the answer."""
    over = over or {}
    if "public_key" not in over:
        over["public_key"] = _key(over_key).public_key
    ctx = pop_context(**over)
    answer_bytes = pr.pop_answer(challenge(), ctx)
    if changed is not None:
        answer_bytes = changed(answer_bytes)
    stored = None
    if row:
        stored = {"challenge_id": CHALLENGE_ID, "person_id": PERSON, "component_id": COMPONENT, "expiry": EXPIRY,
                  "used": used, "challenge": io.hexval(challenge())}
    entry = {"name": name, "kind": "pop-check", "row": stored,
             "request": {"caller": caller, "component_id": component, "challenge_id": challenge_id,
                         "answer": io.hexval(answer_bytes), "answered_over": _context_entry(ctx, over_key)},
             "now": now, "component_status": status}
    if changed is not None:
        entry["request"]["answer_changed"] = True
    # The answer and the row's used flag after the check, from the reference itself.
    rows = {CHALLENGE_ID: pr.ChallengeRow(CHALLENGE_ID, PERSON, COMPONENT, EXPIRY, used, challenge())} if row else {}
    request = pr.PopRequest(caller, component, challenge_id, answer_bytes, ctx)
    got, after = pr.check_pop(rows, component_rows(status), request, now)
    assert got == answer, (name, got)
    entry.update({"answer": answer, "used_after": None if after is None else after.used})
    return entry


def component_rows(status: str = "pending-pop") -> dict:
    """The component rows, the challenge's own component with ``status``."""
    return {c["component_id"]: pr.Component(c["component_id"], c["person_id"], c["generation"],
                                            _key(c["key"]).public_key,
                                            status if c["component_id"] == COMPONENT else "pending-pop")
            for c in components()}


def flip_last(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 0x01])


def pop_checks() -> list:
    return [
        pop_check("accepted, a second before the expiry", pr.ACCEPTED),
        pop_check("the answer replayed", pr.USED, used=True),
        pop_check("the component is already active", pr.NOT_PENDING, status="active"),
        pop_check("the component is retired", pr.NOT_PENDING, status="retired"),
        pop_check("expired, at the expiry", pr.EXPIRED, now=EXPIRY),
        pop_check("expired, after the expiry", pr.EXPIRED, now=EXPIRY + 1),
        pop_check("a request for another person's component", pr.NOT_YOURS, caller=OTHER_PERSON),
        pop_check("a challenge id the server never issued", pr.NOT_FOUND, row=False),
        pop_check("a request naming another component of the same person", pr.OTHER_COMPONENT,
                  component=SECOND_COMPONENT),
        pop_check("an answer over the context of another component id", pr.MAC_MISMATCH,
                  over={"component_id": SECOND_COMPONENT}),
        pop_check("an answer over the context of another person id", pr.MAC_MISMATCH,
                  over={"person_id": OTHER_PERSON}),
        pop_check("an answer over the context of another challenge id", pr.MAC_MISMATCH,
                  over={"challenge_id": OTHER_CHALLENGE_ID}),
        pop_check("an answer over the context of another key", pr.MAC_MISMATCH, over_key=OTHER_KEY),
        pop_check("an answer over the context of another generation", pr.MAC_MISMATCH, over={"generation": 2}),
        pop_check("an answer over the context with the expiry changed", pr.MAC_MISMATCH,
                  over={"expiry": EXPIRY + pr.CHALLENGE_LIFETIME}),
        pop_check("an answer of the right length with its last byte changed", pr.MAC_MISMATCH, changed=flip_last),
        pop_check("an answer one byte short", pr.ANSWER_MALFORMED, changed=lambda a: a[:-1]),
    ]


def later_pop_checks() -> list:
    """The checks added after the first set, written after every refusal of it so that none of those moves."""
    return [
        # The row's expiry has passed; the answer was made over a context that claims a later one. The check
        # reads the expiry from the row, so this is expired; one that read the request's would go on to the MAC.
        pop_check("expired, while the answer claims a later expiry", pr.EXPIRED, now=EXPIRY + 1,
                  over={"expiry": EXPIRY + pr.CHALLENGE_LIFETIME}),
        # 49 bytes whose first 48 are the right answer: an answer that is not 48 bytes is malformed, and the
        # challenge is not used.
        pop_check("an answer one byte longer, its first 48 bytes the right answer", pr.ANSWER_MALFORMED,
                  changed=lambda a: a + b"\x00"),
    ]


def pop_open(name, *, key=PERSON_KEY, over=None, flip=None) -> dict:
    """A refusal of the opening: the case's sealed challenge, opened with ``key`` under the context ``over``."""
    case = pop_case()
    sealed = io.hexjoin(case["sealed_challenge"])
    if flip is not None:
        sealed = sealed[:flip] + bytes([sealed[flip] ^ 0x01]) + sealed[flip + 1:]
    over = dict(over or {})
    ctx = pop_context(**over)
    try:
        pr.open_challenge(_key(key), sealed, ctx)
    except pr.NotOpened:
        pass
    else:
        raise AssertionError(name)
    entry = {"name": name, "kind": "pop-open", "case": POP_CASE, "opened_with": key,
             "context": _context_entry(ctx, PERSON_KEY)}
    if flip is not None:
        entry["flip_byte_at"] = flip
    entry["answer"] = "does-not-open"
    return entry


def pop_opens() -> list:
    return [
        pop_open("the sealed challenge opened with another key", key=OTHER_KEY),
        pop_open("the sealed challenge opened under the info of another challenge id",
                 over={"challenge_id": OTHER_CHALLENGE_ID}),
        pop_open("the sealed challenge with a byte of its ciphertext changed", flip=v3.ENC_BYTES),
    ]


def store_path(name, path, blob, source) -> dict:
    return {"name": name, "kind": "store-path", "path": path, "from": source, "blob": io.hexval(blob),
            "answer": pr.v2_store_decision(path, blob)}


def store_paths() -> list:
    v3_cases = {c["name"]: io.hexjoin(c["wrap"]) for c in io.load(io.CRYPTO / "hybrid-wrap-v3" /
                                                                   "hybrid-wrap-v3.json")["cases"]}
    direct = base64.b64decode(io.load(io.CRYPTO / "direct-wrap-v2" / "direct-wrap-v2-baseline.json")
                              ["expected"]["wrapped_dek_b64"])
    teampriv = base64.b64decode(io.load(io.CRYPTO / "team-wrap-v2" / "team-priv-v2-baseline.json")
                                ["expected"]["wrapped_key_b64"])
    version_3 = direct[:4] + b"\x03" + direct[5:]
    out = [
        store_path("a version-3 direct wrap given to the version-2 direct path", "direct", v3_cases["direct"],
                   "hybrid-wrap-v3/hybrid-wrap-v3.json, case \"direct\""),
        store_path("a version-3 team private-key wrap given to the version-2 team private-key path", "teampriv",
                   v3_cases["team private key, with the classical key"],
                   "hybrid-wrap-v3/hybrid-wrap-v3.json, case \"team private key, with the classical key\""),
        store_path("a version-3 team data-key wrap given to the version-2 team data-key path", "team",
                   v3_cases["team data key"], "hybrid-wrap-v3/hybrid-wrap-v3.json, case \"team data key\""),
        store_path("a version-2 direct wrap with its version byte changed to 3", "direct", version_3,
                   "direct-wrap-v2/direct-wrap-v2-baseline.json, the byte at 4 set to 3"),
        store_path("a version-2 direct wrap given to the version-2 team data-key path", "team", direct,
                   "direct-wrap-v2/direct-wrap-v2-baseline.json"),
        store_path("a version-2 direct wrap given to its own path", "direct", direct,
                   "direct-wrap-v2/direct-wrap-v2-baseline.json"),
        store_path("a version-2 team private-key wrap given to its own path", "teampriv", teampriv,
                   "team-wrap-v2/team-priv-v2-baseline.json"),
    ]
    expected = [pr.NOT_VERSION_2] * 4 + [pr.OTHER_PURPOSE, pr.STORED, pr.STORED]
    assert [r["answer"] for r in out] == expected
    return out


def wrap_epoch() -> dict:
    case = earlier_case()
    ctx = v3.Context("vault", VAULT, "user", PERSON, v3.KEY_SUITE_HYBRID, GENERATION, CURRENT_EPOCH)
    try:
        v3.open_wrap("direct", 0x0204, io.hexjoin(case["wrap"]), ctx, _key(PERSON_KEY))
    except v3.Refused as refused:
        answer, step = refused.answer, refused.step
    else:
        raise AssertionError("a wrap of an earlier epoch opened as the current one")
    return {"name": "a wrap of an earlier epoch read as the current epoch", "kind": "wrap-epoch",
            "case": EARLIER_CASE, "read_as_epoch": CURRENT_EPOCH, "answer": answer, "step": step}


def lineage_refusal(name, v2_wrap, v3_present, bound, request_wrap=None) -> dict:
    team = io.hexjoin(team_wrap()["wrap"])
    epoch = pr.TeamEpoch(v2_wrap, team if v3_present else None)
    tag = tag_over(bound)
    ok = pr.verify_hierarchical_lineage_tag(tag, bytes.fromhex(kp._FIXED["dek_hex"]), next_epoch=epoch,
                                            request_team_wrap=request_wrap, **lineage_values())
    assert not ok, name
    return {"name": name, "kind": "lineage", "case": V3_ONLY_CASE,
            "next_epoch_holds": {"version_2_team_wrap": None if v2_wrap is None else io.hexval(v2_wrap),
                                 "version_3_team_wrap": v3_present},
            "request_team_wrap": None if request_wrap is None else io.hexval(request_wrap),
            "tag_over_sha256": io.hexval(hashlib.sha256(bound).digest()),
            "lineage_tag_b64": base64.b64encode(tag).decode("ascii"), "answer": "does-not-verify"}


def lineage_refusals() -> list:
    v2, team = v2_team_wrap(), io.hexjoin(team_wrap()["wrap"])
    return [
        lineage_refusal("a tag over a version-2 wrap for an epoch that has none", None, True, v2, request_wrap=v2),
        lineage_refusal("a tag over the 0x0213 wrap for an epoch that keeps its version-2 wrap", v2, True, team),
        lineage_refusal("a tag for an epoch with no team data-key wrap", None, False, team),
    ]


def rotation_refusal(name, bound: bytes, tag_over: str, next_team_epoch: int = ROTATION_GENERATION) -> dict:
    tag = rotation_tag(bound, next_team_epoch)
    ok = pr.verify_rotation_lineage_tag(tag, bytes.fromhex(kp._FIXED["next_dek_hex"]), rows=rotation_rows(),
                                        v2_team_wraps=rotation_v2_wraps(), **rotation_values(next_team_epoch))
    assert not ok, name
    return {"name": name, "kind": "lineage-rotation", "case": ROTATION_CASE, "next_team_epoch": next_team_epoch,
            "tag_over": tag_over, "tag_over_sha256": io.hexval(hashlib.sha256(bound).digest()),
            "lineage_tag_b64": base64.b64encode(tag).decode("ascii"), "answer": "does-not-verify"}


def rotation_refusals() -> list:
    previous, new = rotation_rows()
    return [
        rotation_refusal("a tag over the base64 text of the new epoch's row", new.blob_b64.encode("ascii"),
                         "the base64 text of the row of the new epoch"),
        rotation_refusal("a tag over the row of the previous epoch", base64.b64decode(previous.blob_b64),
                         "the row of the previous epoch"),
        rotation_refusal("a tag that names the previous generation as the new epoch's",
                         base64.b64decode(new.blob_b64), "the row of the new epoch", NEXT_TEAM_GENERATION),
    ]


def _wraps_v3() -> tuple:
    return io.load(io.CRYPTO / WRAPS_V3), io.load(io.CRYPTO / WRAPS_V3_REFUSALS)


def backfill_member() -> str:
    """The member the back-filled team private-key list of hybrid-wrap-v3/ is sealed to."""
    (case,) = [c for c in _wraps_v3()[0]["cases"] if c["name"] == BACKFILL_LIST]
    return case["context"]["recipient_id"]


def backfill_vault(**changes) -> dict:
    """The vault as the server reads it for the generation back-fill, as a vector holds it."""
    member = backfill_member()
    vault = {"vault_id": VAULT,
             "epoch_generations": [{"epoch": e, "generation": g} for e, g in BACKFILL_EPOCHS.items()],
             "holders": [{"person_id": PERSON, "generations": [2, 3]}, {"person_id": member, "generations": [2, 3]}],
             "managers": [PERSON],
             "team_components": [{"generation": 2, "status": "active"}, {"generation": 3, "status": "active"}],
             "person_components": [{"component_id": MEMBER_COMPONENT, "person_id": member, "status": "active"}],
             "verified": []}
    vault.update(changes)
    return vault


def generation_vault(entry: dict) -> pr.GenerationVault:
    return pr.GenerationVault(
        vault_id=entry["vault_id"],
        epoch_generations={e["epoch"]: e["generation"] for e in entry["epoch_generations"]},
        holders={h["person_id"]: frozenset(h["generations"]) for h in entry["holders"]},
        managers=frozenset(entry["managers"]),
        team_components={t["generation"]: t["status"] for t in entry["team_components"]},
        person_components={c["component_id"]: (c["person_id"], c["status"]) for c in entry["person_components"]},
        verified=frozenset((v["kind"], v["epoch"], v["recipient_id"], v["component"]) for v in entry["verified"]))


def backfill_blob(source: str) -> bytes:
    """The wrap a version-3 store-path row names: a case of hybrid-wrap-v3/, or the wrap of a refusal there."""
    cases, refused = _wraps_v3()
    if source == SEALED_TO_CURRENT:
        (refusal,) = [r for r in refused["cases"] if r["name"] == source]
        return b"".join(bytes.fromhex(op["hex"]) for op in refusal["edit"]["wire"][1:])
    (case,) = [c for c in cases["cases"] if c["name"] == source]
    return io.hexjoin(case["wrap"])


def _write(kind: str, *, epoch=None, recipient=None, component=None, writer=PERSON) -> dict:
    if kind == "team":
        return {"kind": kind, "writer": writer, "epoch": 5 if epoch is None else epoch, "recipient_id": VAULT,
                "component": 2 if component is None else component}
    return {"kind": kind, "writer": writer, "epoch": 2 if epoch is None else epoch,
            "recipient_id": recipient or backfill_member(), "component": component or MEMBER_COMPONENT}


def backfill_store(name, source, write, answer, vault=None) -> dict:
    vault = vault or backfill_vault()
    blob = backfill_blob(source)
    where = WRAPS_V3_REFUSALS + ', refusal "' if source == SEALED_TO_CURRENT else WRAPS_V3 + ', case "'
    got = pr.generation_store_decision(generation_vault(vault), pr.GenerationWrite(blob=blob, **write))
    assert got == answer, (name, got)
    return {"name": name, "kind": "store-path", "version": 3, "path": write["kind"], "from": where + source + '"',
            "blob": io.hexval(blob), "vault": vault, "write": write, "answer": answer}


def backfill_stores() -> list:
    member = backfill_member()
    holds_three = [{"person_id": PERSON, "generations": [2, 3]}, {"person_id": member, "generations": [3]}]
    retired = [{"component_id": MEMBER_COMPONENT, "person_id": member, "status": "retired"}]
    out = [
        backfill_store("a back-filled team private-key wrap at generation 2 to a member who holds it", BACKFILL_LIST,
                       _write("teampriv"), pr.BACKFILL_STORED),
        backfill_store("a back-filled team private-key wrap at generation 2 to a member who holds only generation 3",
                       BACKFILL_LIST, _write("teampriv"), pr.NOT_HELD, backfill_vault(holders=holds_three)),
        backfill_store("a back-filled team private-key wrap to a retired component", BACKFILL_LIST,
                       _write("teampriv"), pr.COMPONENT_NOT_ACTIVE, backfill_vault(person_components=retired)),
        backfill_store("a back-fill at generation 2 by a manager who does not hold it", BACKFILL_LIST,
                       _write("teampriv"), pr.WRITER_NOT_HOLDER, backfill_vault(holders=[
                           {"person_id": PERSON, "generations": [3]}, {"person_id": member, "generations": [2, 3]}])),
        backfill_store("a back-fill over a verified row", BACKFILL_LIST, _write("teampriv"), pr.VERIFIED_ROW_KEPT,
                       backfill_vault(verified=[{"kind": "teampriv", "epoch": 2, "recipient_id": member,
                                                 "component": MEMBER_COMPONENT}])),
        backfill_store("a back-filled team data-key wrap of an epoch of generation 2, sealed to its generation",
                       BACKFILL_TEAM, _write("team"), pr.BACKFILL_STORED),
        backfill_store("a team data-key wrap of an epoch of generation 2 sealed to generation 3's component",
                       SEALED_TO_CURRENT, _write("team", component=3), pr.OTHER_GENERATION),
    ]
    return out


def backfill_count(name, kind, epoch, recipient_id, component, counts, vault) -> dict:
    got = pr.generation_row_counts(generation_vault(vault), kind, epoch, recipient_id, component)
    assert got == counts, name
    return {"name": name, "kind": "count", "row": {"kind": kind, "epoch": epoch, "recipient_id": recipient_id,
                                                   "component": component},
            "vault": vault, "answer": "counts" if counts else "does-not-count"}


def backfill_counts() -> list:
    member = backfill_member()
    retired = [{"component_id": MEMBER_COMPONENT, "person_id": member, "status": "retired"}]
    team_retired = [{"generation": 2, "status": "retired"}, {"generation": 3, "status": "active"}]
    return [
        backfill_count("a team private-key row sealed to its recipient's active component", "teampriv", 2, member,
                       MEMBER_COMPONENT, True, backfill_vault()),
        backfill_count("a team private-key row sealed to a component retired since", "teampriv", 2, member,
                       MEMBER_COMPONENT, False, backfill_vault(person_components=retired)),
        backfill_count("a team data-key row of an epoch of generation 2 sealed to generation 3's component", "team",
                       5, VAULT, 3, False, backfill_vault()),
        backfill_count("a team data-key row sealed to its generation's component, retired since", "team", 5, VAULT,
                       2, False, backfill_vault(team_components=team_retired)),
    ]


# --------------------------------------------------------------------------------------------------------------
# Key proof, 14.3 and 14.4: operation 0x08 (an account statement) and 0x09 (a wrap write)
# --------------------------------------------------------------------------------------------------------------

# The hierarchical vault of hybrid-wrap-v3/ at data-key epoch 7, team generation 3; its key-proof verifier is the
# classical team key of generation 3. The person of the proof of possession manages it; the member does not.
PROOF_NOW = EXPIRY - 60
PROOF_DEK_EPOCH, PROOF_TEAM_EPOCH = 7, 3
VERIFIER_KEY = "team classical"
LIST_V3 = "team private key, with the classical key"
LIST_V3_OTHER = "team private key, with a key type this reader does not implement"

KIT_CASE = "an account statement: a kit acknowledgement"
WEB_ONLY_CASE = "an account statement: the choice to use only the web app"
OWN_REPORT_CASE = "an account statement: a member's report of rows sealed to their own component"
TEAM_REPORT_CASE = "an account statement: a team data-key row reported by a holder who does not manage the vault"
BACKFILL_WRITE_CASE = "a wrap write: the generation back-fill"
REGRANT_WRITE_CASE = "a wrap write: a re-grant to a member's new component"


def named_uuid(name: str) -> str:
    """A fixed version-4 UUID from a name."""
    raw = bytearray(pr.named_bytes(name + " uuid", 16))
    raw[6] = 0x40 | raw[6] & 0x0F
    raw[8] = 0x80 | raw[8] & 0x3F
    text = raw.hex()
    return f"{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:]}"


def _identity_scalar_hex(person: str) -> str:
    """The identity key of the person of the proof of possession is the key proof's fixed one (as in 0x07)."""
    if person == PERSON:
        return kp._FIXED["identity_scalar_hex"]
    return pr.named_scalar(f"identity key of {person}").hex()


def _classical_scalar(name: str) -> bytes:
    (key,) = [k for k in _wraps_v3()[0]["classical_keys"] if k["name"] == name]
    return io.hexjoin(key["p384_scalar"])


def _pem_of_scalar(scalar: bytes) -> str:
    return kp.public_pem(v3.p384_private(scalar))


def proof_challenge_entry(name: str, op: int, person: str, *, vault: bool, pins: tuple = None) -> dict:
    """A challenge row as a vector holds it: from the account table (no vault), or from the vault table with the
    vault and the epochs it pins (the hierarchical vault's unless ``pins`` names others)."""
    scalar = pr.named_scalar(name + " server one-time key")
    entry = {"challenge_id": named_uuid(name + " challenge"), "person_id": person, "op": f"0x{op:02x}",
             "nonce_b64": base64.b64encode(pr.named_bytes(name + " nonce", 32)).decode("ascii"),
             "server_scalar": io.hexval(scalar), "server_public_point": io.hexval(kp.point(_pem_of_scalar(scalar))),
             "expiry": EXPIRY}
    if vault:
        vault_id, dek_epoch, team_epoch = pins or (VAULT, PROOF_DEK_EPOCH, PROOF_TEAM_EPOCH)
        entry.update({"vault_id": vault_id, "dek_epoch": dek_epoch, "team_epoch": team_epoch})
    return entry


def proof_challenge(entry: dict) -> pr.ProofChallenge:
    return pr.ProofChallenge(entry["challenge_id"], entry["person_id"], int(entry["op"], 16), entry["nonce_b64"],
                             io.hexjoin(entry["server_scalar"]), entry["expiry"], entry.get("vault_id"),
                             entry.get("dek_epoch", 0), entry.get("team_epoch", 0))


def account_entry(person: str, component: str = None) -> dict:
    scalar = _identity_scalar_hex(person)
    identity = kp.private_from_scalar(scalar)
    component = component or (COMPONENT if person == PERSON else MEMBER_COMPONENT)
    return {"person_id": person, "identity_scalar": io.hexval(bytes.fromhex(scalar)),
            "identity_public_point": io.hexval(kp.point(kp.public_pem(identity))),
            "components": [{"component_id": component, "status": "active"}]}


def _identity_key(entry: dict):
    return kp.private_from_scalar(io.hexjoin(entry["identity_scalar"]).hex())


def proof_account(entry: dict) -> pr.ProofAccount:
    return pr.ProofAccount(entry["person_id"], kp.public_pem(_identity_key(entry)),
                           {c["component_id"]: c["status"] for c in entry["components"]},
                           entry.get("open_failure_reports", 0))


def proof_links(entries) -> dict:
    """The links as the server holds them, from a case's ``links``."""
    return {e["link_id"]: pr.LinkRow(e["link_id"], e["owner"], e["link_kind"],
                                     io.hexjoin(e["wrap_sha256"]) if e.get("wrap_sha256") else None)
            for e in entries or []}


def stored_row_entry(label: str, kind: str, epoch: int, component, source: str) -> dict:
    recipient = VAULT if kind == "team" else backfill_member()
    return {"row_id": named_uuid("row " + label), "vault_id": VAULT, "kind": kind, "epoch": epoch,
            "recipient_id": recipient, "component": component, "wrap_case": source,
            "wrap_sha256": io.hexval(hashlib.sha256(backfill_blob(source)).digest())}


def stored_rows(regrant_source: str = LIST_V3) -> list:
    return [stored_row_entry("generation 2 list", "teampriv", 2, MEMBER_COMPONENT, BACKFILL_LIST),
            stored_row_entry("generation 3 list", "teampriv", 3, MEMBER_COMPONENT, regrant_source),
            stored_row_entry("epoch 5 team data key", "team", 5, 2, BACKFILL_TEAM)]


# Each team generation's classical key, by the name of its scalar in hybrid-wrap-v3/: the one its version-2 team
# private-key rows open to, and the one its classical component holds when it was written right.
CLASSICAL_KEYS = {2: "team classical generation 2", 3: VERIFIER_KEY}


def proof_vault_entry(*, team_components=(2, 3), rows=None, holders=None, dek_epoch=PROOF_DEK_EPOCH,
                      classical=None, version_2=None) -> dict:
    """The hierarchical vault as a vector holds it. ``classical`` (the vault of a report) gives each generation's
    classical component by key name, and the vault then also holds the key each generation's version-2 rows open
    to: ``version_2``, or by default each generation's own; an empty one once no version-2 value is left."""
    changes = {"team_components": [{"generation": g, "status": "active"} for g in team_components]}
    if holders is not None:
        changes["holders"] = holders
    entry = {**backfill_vault(**changes), "mode": "hierarchical", "dek_epoch": dek_epoch,
             "team_epoch": PROOF_TEAM_EPOCH, "verifier_key": VERIFIER_KEY,
             "verifier_point": io.hexval(kp.point(_pem_of_scalar(_classical_scalar(VERIFIER_KEY)))),
             "rows": stored_rows() if rows is None else rows}
    if classical is not None:
        entry["classical_components"] = [{"generation": g, "classical_key": n} for g, n in classical.items()]
        kept = CLASSICAL_KEYS if version_2 is None else version_2
        entry["version_2_team_keys"] = [{"generation": g, "classical_key": n} for g, n in kept.items()]
        entry["version_2_team_epochs"] = [e for e, g in BACKFILL_EPOCHS.items() if g in kept]
    return entry


def _classical_points(entries: list) -> dict:
    return {e["generation"]: kp.point(_pem_of_scalar(_classical_scalar(e["classical_key"]))) for e in entries}


def _stored_rows(entry: dict) -> dict:
    """The stored rows. A row's state is written only when it has one: ``created_by``; ``verified_by`` (present
    when the row is verified, null when that account is deleted); ``failed_by``, the people whose failure report on
    it took effect; ``recorded_by``, those whose report was recorded with no effect; ``closed``, each report a
    manager closed, with the SHA-256 of the wrap it named."""
    return {r["row_id"]: pr.StoredRow(r["row_id"], r["vault_id"], r["kind"], r["epoch"], r["recipient_id"],
                                      r["component"], io.hexjoin(r["wrap_sha256"]), r.get("created_by"),
                                      "verified_by" in r, r.get("verified_by"), frozenset(r.get("failed_by", ())),
                                      frozenset(r.get("recorded_by", ())),
                                      frozenset((c["person_id"], io.hexjoin(c["wrap_sha256"]))
                                                for c in r.get("closed", ())))
            for r in entry["rows"]}


def _vault_extras(entry: dict) -> dict:
    """The fields a vault entry holds only when it has them: name-index holders by version, the name-index versions
    and (direct) epochs that keep a version-2 form, and each generation's component writer."""
    return {"index_holders": {h["person_id"]: frozenset(h["versions"]) for h in entry.get("index_holders", [])},
            "version_2_index": frozenset(entry.get("version_2_index", []))}


def _vaults(vault, other_vaults=None) -> dict:
    """The vaults of a statement's check by id: the case's own and any other a vector holds beside it."""
    entries = ([vault] if vault is not None else []) + list(other_vaults or [])
    return {e["vault_id"]: proof_vault(e) for e in entries}


def proof_vault(entry: dict):
    """A vault entry as the reference reads it, its failure reports as made in it (``pr.with_report_holdings``)."""
    if entry["mode"] == "direct":
        return pr.with_report_holdings(direct_vault(entry))
    return pr.with_report_holdings(pr.ProofVault(entry["mode"], entry["dek_epoch"], entry["team_epoch"],
                         _pem_of_scalar(_classical_scalar(entry["verifier_key"])), generation_vault(entry),
                         _stored_rows(entry), _classical_points(entry.get("classical_components", [])),
                         _classical_points(entry.get("version_2_team_keys", [])), **_vault_extras(entry),
                         component_writers={w["generation"]: w["person_id"]
                                            for w in entry.get("component_writers", [])},
                         version_2_team_epochs=frozenset(entry.get("version_2_team_epochs", [])),
                         retirement_epoch=entry.get("retirement_epoch"), v3_only_epoch=entry.get("v3_only_epoch")))


def direct_vault(entry: dict) -> pr.DirectVault:
    return pr.DirectVault(
        vault_id=entry["vault_id"], dek_epoch=entry["dek_epoch"], team_epoch=entry["team_epoch"],
        verifier_pem=_pem_of_scalar(io.hexjoin(entry["verifier_scalar"])),
        retirement_epoch=entry["retirement_epoch"], v3_only_epoch=entry["v3_only_epoch"],
        managers=frozenset(entry["managers"]),
        members={m["person_id"]: frozenset(m["epochs"]) for m in entry["members"]},
        person_components={c["component_id"]: (c["person_id"], c["status"]) for c in entry["person_components"]},
        grants={g["recipient_id"]: (frozenset(g["epochs"]), g["at_epoch"]) for g in entry["grants"]},
        rows=_stored_rows(entry), **_vault_extras(entry),
        verified=frozenset((v["kind"], v["epoch"], v["recipient_id"], v["component"])
                           for v in entry.get("verified", [])),
        version_2_epochs=frozenset(entry.get("version_2_epochs", [])))


def _verifier_private(vault: dict):
    """The current key's private half: the classical team key of the current generation, or in a direct vault the
    current epoch's proof key."""
    if vault["mode"] == "direct":
        return v3.p384_private(io.hexjoin(vault["verifier_scalar"]))
    return v3.p384_private(_classical_scalar(vault["verifier_key"]))


def statement_proof(challenge: dict, account: dict, body: bytes, op: int = pr.OP_ACCOUNT_STATEMENT) -> tuple:
    values = {"challenge_id": challenge["challenge_id"], "nonce_b64": challenge["nonce_b64"],
              "user_id": account["person_id"], "identity_pem": proof_account(account).identity_pem, "body": body,
              "op": op}
    fields = pr.account_statement_transcript_fields(**values)
    transcript = pr.account_statement_transcript(**values)
    server_pem = _pem_of_scalar(io.hexjoin(challenge["server_scalar"]))
    mac = kp.role_mac("identity", _identity_key(account), server_pem, transcript)
    return fields, transcript, mac


def vault_proof(challenge: dict, account: dict, vault: dict, body: bytes, op: int = pr.OP_WRAP_WRITE) -> tuple:
    values = {"op": op, "challenge_id": challenge["challenge_id"], "nonce_b64": challenge["nonce_b64"],
              "user_id": account["person_id"], "vault_id": challenge.get("vault_id", VAULT), "mode": vault["mode"],
              "dek_epoch": challenge.get("dek_epoch", PROOF_DEK_EPOCH),
              "team_epoch": challenge.get("team_epoch", PROOF_TEAM_EPOCH),
              "identity_pem": proof_account(account).identity_pem,
              "current_pem": kp.public_pem(_verifier_private(vault)), "body": body}
    fields = pr.vault_transcript_fields(**values)
    transcript = pr.vault_transcript(**values)
    server_pem = _pem_of_scalar(io.hexjoin(challenge["server_scalar"]))
    identity = _identity_key(account)
    current = _verifier_private(vault)
    macs = {"identity": kp.role_mac("identity", identity, server_pem, transcript),
            "current-key": kp.role_mac("current-key", current, server_pem, transcript),
            "identity key, current-key label": kp.role_mac("current-key", identity, server_pem, transcript)}
    return fields, transcript, macs


def run_check(route: int, challenge: dict, account: dict, vault, header: str, body: bytes, now: int,
              links=None, other_vaults=None) -> str:
    """The server's answer, from the state a vector holds."""
    challenges = {challenge["challenge_id"]: proof_challenge(challenge)}
    if route == pr.OP_ACCOUNT_STATEMENT:
        vaults = _vaults(vault, other_vaults)
        return pr.check_account_statement(challenges=challenges, account=proof_account(account), vaults=vaults,
                                          header=header, body=body, now=now, links=proof_links(links))
    return pr.check_vault_proof(route_op=route, challenges=challenges, account=proof_account(account),
                                vault=proof_vault(vault), header=header, body=body, now=now,
                                vaults=_vaults(vault, other_vaults))


def _report_rows(names: list, rows: list) -> list:
    by_label = {r["row_id"]: r for r in rows}
    return [{"row_id": by_label[i]["row_id"], "epoch": by_label[i]["epoch"],
             "wrap_sha256": "".join(by_label[i]["wrap_sha256"])} for i in names]


def statement_case(name: str, statement: str, person: str, *, vault=None, component=None, links=None,
                   wraps=None, **values) -> dict:
    challenge = proof_challenge_entry(name, pr.OP_ACCOUNT_STATEMENT, person, vault=False)
    account = account_entry(person, component)
    body = pr.statement_body(statement, **values)
    fields, transcript, mac = statement_proof(challenge, account, body)
    header = kp.proof_header(challenge["challenge_id"], mac, None, None)
    answer = run_check(pr.OP_ACCOUNT_STATEMENT, challenge, account, vault, header, body, PROOF_NOW, links)
    assert answer == pr.PROOF_ACCEPTED, (name, answer)
    extra = {"links": links} if links is not None else {}
    if wraps is not None:
        extra["wraps"] = wraps
    return {
        "name": name, "kind": "account-statement", "op": "0x08", "statement": statement, "route": "0x08",
        "now": PROOF_NOW, "challenge": challenge, "account": account, "vault": vault, **extra,
        "body": io.hexval(body),
        "transcript_fields": [{"field": n, "hex": io.hexval(v)}
                              for (n, _), v in zip(pr.ACCOUNT_STATEMENT_TRANSCRIPT_FIELDS, fields)],
        "transcript_sha256": io.hexval(transcript), "mac_identity_b64url": kp.b64url(mac),
        "header": header.split("."),
        "answer": answer,
    }


def statement_cases() -> list:
    vault = proof_vault_entry(classical=CLASSICAL_KEYS)
    rows = [r["row_id"] for r in vault["rows"]]
    member = backfill_member()
    return [
        statement_case(KIT_CASE, "kit-acknowledged", PERSON, component_ids=[COMPONENT]),
        statement_case(WEB_ONLY_CASE, "web-only", PERSON),
        statement_case(OWN_REPORT_CASE, "verified", member, vault=vault, vault_id=VAULT,
                       rows=_report_rows(rows[:2], vault["rows"])),
        statement_case(TEAM_REPORT_CASE, "verified", member, vault=vault, vault_id=VAULT,
                       rows=_report_rows(rows[2:], vault["rows"])),
    ]


def _write_row(label: str, kind: str, epoch: int, component, source: str) -> dict:
    return {"row_id": named_uuid("row " + label), "kind": kind, "epoch": epoch,
            "recipient_id": VAULT if kind == "team" else backfill_member(), "component": component,
            "blob": backfill_blob(source)}


def team_components(generation: int, hybrid: str, classical: str) -> list:
    """A generation's two team components, written together: the hybrid key of hybrid-wrap-v3/ named ``hybrid``
    and the uncompressed point of the classical key named ``classical``, which the browser derives from the
    generation's team private key."""
    return [{"generation": generation, "kind": "hybrid",
             "public_key": v3.HybridKey.from_seed(v3.named_hybrid_seed(hybrid)).public_key},
            {"generation": generation, "kind": "classical",
             "public_key": kp.point(_pem_of_scalar(_classical_scalar(classical)))}]


def backfill_rows() -> list:
    return [_write_row("generation 2 list", "teampriv", 2, MEMBER_COMPONENT, BACKFILL_LIST),
            _write_row("epoch 5 team data key", "team", 5, 2, BACKFILL_TEAM)]


def backfill_write() -> tuple:
    """The generation back-fill: generation 2's two team components, its team private-key list to the member,
    and the data key of its epoch 5 sealed to its hybrid component."""
    components = team_components(2, "team generation 2", CLASSICAL_KEYS[2])
    return pr.wrap_write_body(VAULT, backfill_rows(), components), [BACKFILL_LIST, BACKFILL_TEAM]


def regrant_write() -> tuple:
    rows = [_write_row("generation 3 list", "teampriv", 3, MEMBER_COMPONENT, LIST_V3)]
    return pr.wrap_write_body(VAULT, rows), [LIST_V3]


def wrap_write_case(name: str, write: str, body: bytes, sources: list, vault: dict, wraps: list = None) -> dict:
    """A wrap write, its rows' wraps named by their case in hybrid-wrap-v3/ (``writes_cases``) or, for the direct
    vault, given whole (``wraps``)."""
    pins = (vault["vault_id"], vault["dek_epoch"], vault["team_epoch"]) if vault["mode"] == "direct" else None
    challenge = proof_challenge_entry(name, pr.OP_WRAP_WRITE, PERSON, vault=True, pins=pins)
    account = account_entry(PERSON)
    fields, transcript, macs = vault_proof(challenge, account, vault, body)
    header = kp.proof_header(challenge["challenge_id"], macs["identity"], macs["current-key"], None)
    answer = run_check(pr.OP_WRAP_WRITE, challenge, account, vault, header, body, PROOF_NOW)
    assert answer == pr.PROOF_ACCEPTED, (name, answer)
    return {
        "name": name, "kind": "wrap-write", "op": "0x09", "write": write, "route": "0x09", "now": PROOF_NOW,
        "challenge": challenge, "account": account, "vault": vault, "body": io.hexval(body),
        **({"writes_cases": list(sources)} if wraps is None else {"wraps": wraps}),
        "transcript_fields": [{"field": n, "hex": io.hexval(v)} for (n, _), v in zip(pr.VAULT_TRANSCRIPT_FIELDS,
                                                                                    fields)],
        "transcript_sha256": io.hexval(transcript),
        "macs_b64url": {"identity": kp.b64url(macs["identity"]), "current-key": kp.b64url(macs["current-key"])},
        "header": header.split("."), "answer": answer,
    }


def wrap_write_cases() -> list:
    body, sources = backfill_write()
    regrant, regrant_sources = regrant_write()
    # The back-fill's vault keeps every version-2 form it had (generation 3's classical component is stored; the
    # write adds generation 2's): a back-fill is taken only while one is left.
    vault = proof_vault_entry(team_components=(3,), rows=[], classical={3: VERIFIER_KEY})
    return [wrap_write_case(BACKFILL_WRITE_CASE, "back-fill", body, sources, vault),
            wrap_write_case(REGRANT_WRITE_CASE, "re-grant", regrant, regrant_sources, proof_vault_entry(rows=[]))]


def _spaced(body: bytes) -> bytes:
    """The same JSON value serialized again with a space after each separator."""
    return json.dumps(json.loads(body), separators=(", ", ": ")).encode("ascii")


def proof_refusal(name: str, base: dict, answer: str, *, route=None, challenge=None, account=None, vault=None,
                  body=None, header=None, now=None, links=None, other_vaults=None) -> dict:
    """A refused request, as the changes from the case it is made from: the route it is sent to, and whichever of
    the challenge row, the caller, the vault, the links, the other vaults the server holds, the body and the time
    differ. The header is always written."""
    route_op = int(route or base["route"], 16)
    use = {"challenge": challenge or base["challenge"], "account": account or base["account"],
           "vault": base["vault"] if vault is None else vault,
           "body": io.hexjoin(base["body"]) if body is None else body, "now": base["now"] if now is None else now}
    got = run_check(route_op, use["challenge"], use["account"], use["vault"], header, use["body"], use["now"],
                    base.get("links") if links is None else links, other_vaults)
    assert got == answer, (name, got)
    entry = {"name": name, "kind": base["kind"], "case": base["name"], "route": f"0x{route_op:02x}"}
    for key, value in (("challenge", challenge), ("account", account), ("vault", vault), ("links", links),
                       ("other_vaults", other_vaults), ("now", now)):
        if value is not None:
            entry[key] = value
    if body is not None:
        entry["body"] = io.hexval(body)
    entry.update({"header": header.split("."), "answer": answer})
    return entry


def statement_refusals(cases_by_name: dict) -> list:
    kit, own, team = cases_by_name[KIT_CASE], cases_by_name[OWN_REPORT_CASE], cases_by_name[TEAM_REPORT_CASE]
    member, kit_body, own_body = backfill_member(), io.hexjoin(kit["body"]), io.hexjoin(own["body"])

    def signed(name, base, body, *, op=pr.OP_ACCOUNT_STATEMENT, issued=pr.OP_ACCOUNT_STATEMENT, account=None):
        challenge = proof_challenge_entry(name, issued, (account or base["account"])["person_id"], vault=False)
        mac = statement_proof(challenge, account or base["account"], body, op)[2]
        return challenge, kp.proof_header(challenge["challenge_id"], mac, None, None)

    out = []
    name = "a statement over a challenge issued for operation 0x07"
    challenge, header = signed(name, kit, kit_body, issued=pr.OP_HYBRID_KEY)
    out.append(proof_refusal(name, kit, pr.OTHER_OPERATION, challenge=challenge, header=header))
    name = "a statement whose MAC was made with the operation byte of 0x07"
    challenge, header = signed(name, kit, kit_body, op=pr.OP_HYBRID_KEY)
    out.append(proof_refusal(name, kit, pr.PROOF_FAILED, challenge=challenge, header=header))
    out.append(proof_refusal("a kit acknowledgement sent with another body than its MAC was made over", kit,
                             pr.PROOF_FAILED, body=pr.statement_body("web-only"), header=".".join(kit["header"])))
    out.append(proof_refusal("a kit acknowledgement serialized again with spaces after its MAC was made", kit,
                             pr.PROOF_MALFORMED, body=_spaced(kit_body), header=".".join(kit["header"])))
    name = "a report sent again after one of its rows was replaced"
    challenge, header = signed(name, own, own_body)
    replaced = {**own["vault"], "rows": stored_rows(LIST_V3_OTHER)}
    out.append(proof_refusal(name, own, pr.ROW_CHANGED, challenge=challenge, vault=replaced, header=header))
    name = "a report of rows sealed to another person's component"
    challenge, header = signed(name, own, own_body, account=account_entry(PERSON))
    out.append(proof_refusal(name, own, pr.NOT_REPORTABLE, challenge=challenge, account=account_entry(PERSON),
                             header=header))
    name = "a team data-key row reported by a person who does not hold its generation"
    challenge, header = signed(name, team, io.hexjoin(team["body"]))
    holds = [{"person_id": PERSON, "generations": [2, 3]}, {"person_id": member, "generations": [3]}]
    out.append(proof_refusal(name, team, pr.NOT_REPORTABLE, challenge=challenge,
                             vault=proof_vault_entry(holders=holds), header=header))
    name = "a kit acknowledgement naming another person's component"
    other = pr.statement_body("kit-acknowledged", component_ids=[MEMBER_COMPONENT])
    challenge, header = signed(name, kit, other)
    out.append(proof_refusal(name, kit, pr.NOT_OWN_COMPONENT, challenge=challenge, body=other, header=header))
    out.append(proof_refusal("a statement without its identity MAC", kit, pr.PROOF_MALFORMED,
                             header=f"v1.{kit['challenge']['challenge_id']}.-.-.-"))
    out.append(proof_refusal("a statement over an expired challenge", kit, pr.NO_CHALLENGE,
                             header=".".join(kit["header"]), now=EXPIRY))
    return out


def wrap_write_refusals(cases_by_name: dict) -> list:
    backfill, regrant = cases_by_name[BACKFILL_WRITE_CASE], cases_by_name[REGRANT_WRITE_CASE]
    body, regrant_body = io.hexjoin(backfill["body"]), io.hexjoin(regrant["body"])
    member = account_entry(backfill_member())

    def signed(name, base, payload, *, op=pr.OP_WRAP_WRITE, issued=pr.OP_WRAP_WRITE, account=None, vault=True,
               identity="identity", challenge=None):
        account = account or base["account"]
        challenge = challenge or proof_challenge_entry(name, issued, account["person_id"], vault=vault)
        macs = vault_proof(challenge, account, base["vault"], payload, op)[2]
        return challenge, kp.proof_header(challenge["challenge_id"], macs[identity], macs["current-key"], None)

    out = []
    name = "a share proof offered as a wrap write"
    challenge, header = signed(name, backfill, body, op=pr.OP_SHARE)
    out.append(proof_refusal(name, backfill, pr.PROOF_FAILED, challenge=challenge, header=header))
    name = "a wrap-write proof offered as a share"
    challenge, header = signed(name, backfill, body, issued=pr.OP_SHARE)
    out.append(proof_refusal(name, backfill, pr.PROOF_FAILED, route="0x02", challenge=challenge, header=header))
    name = "a wrap write over a challenge issued for share"
    challenge, header = signed(name, backfill, body, issued=pr.OP_SHARE)
    out.append(proof_refusal(name, backfill, pr.OTHER_OPERATION, challenge=challenge, header=header))
    name = "a wrap write over an account statement's challenge"
    challenge, header = signed(name, backfill, body, issued=pr.OP_ACCOUNT_STATEMENT, vault=False)
    out.append(proof_refusal(name, backfill, pr.NO_CHALLENGE, challenge=challenge, header=header))
    _, header = signed("", backfill, regrant_body, challenge=backfill["challenge"])
    out.append(proof_refusal("a back-fill sent with another body than its MACs were made over", backfill,
                             pr.PROOF_FAILED, header=header))
    out.append(proof_refusal("a re-grant serialized again with spaces after its MACs were made", regrant,
                             pr.PROOF_MALFORMED, body=_spaced(regrant_body), header=".".join(regrant["header"])))
    _, header = signed("", backfill, body, identity="current-key", challenge=backfill["challenge"])
    out.append(proof_refusal("a back-fill whose identity MAC is the current key's MAC", backfill, pr.PROOF_FAILED,
                             header=header))
    _, header = signed("", backfill, body, identity="identity key, current-key label",
                       challenge=backfill["challenge"])
    out.append(proof_refusal("a back-fill whose identity MAC was made under the current key's role label", backfill,
                             pr.PROOF_FAILED, header=header))
    out.append(proof_refusal("a back-fill after the vault's data-key epoch moved", backfill, pr.PROOF_STALE,
                             vault={**backfill["vault"], "dek_epoch": PROOF_DEK_EPOCH + 1},
                             header=".".join(backfill["header"])))
    name = "a wrap write by a member who holds the keys but does not manage the vault"
    challenge, header = signed(name, regrant, regrant_body, account=member)
    out.append(proof_refusal(name, regrant, pr.NOT_A_MANAGER, challenge=challenge, account=member, header=header))
    name = "a back-fill of epoch 5 sealed to generation 3's component"
    rows = [_write_row("epoch 5 team data key", "team", 5, 3, SEALED_TO_CURRENT)]
    wrong = pr.wrap_write_body(VAULT, rows, team_components(2, "team generation 2", CLASSICAL_KEYS[2]))
    challenge, header = signed(name, backfill, wrong)
    out.append(proof_refusal(name, backfill, pr.OTHER_GENERATION, challenge=challenge, body=wrong, header=header))
    name = "a back-fill of a component for a generation that has one"
    challenge, header = signed(name, backfill, body)
    out.append(proof_refusal(name, backfill, pr.COMPONENT_REFUSED, challenge=challenge,
                             vault=proof_vault_entry(rows=[]), header=header))
    return out


# --------------------------------------------------------------------------------------------------------------
# The earlier-files grant of a direct vault (rewrap design, 7.2), and the re-grant that follows it
# --------------------------------------------------------------------------------------------------------------

# A direct vault whose current epoch 4 was made by retirement (retirement_epoch = v3_only_epoch = dek_version = 4),
# so the share's default choice gives the epoch that was current when retirement rotated: epoch 3. Its key-proof
# verifier is the proof key of epoch 4. The person of the proof of possession manages it and holds every epoch;
# the share has given each recipient their row at epoch 4 before the grant.
DIRECT_VAULT = named_uuid("direct vault")
DIRECT_EPOCH, DIRECT_TEAM_EPOCH = 4, 1
GRANTED_EPOCHS = [DIRECT_EPOCH - 1]
GRANTEE, GRANTEE_COMPONENT, GRANTEE_KEY, GRANTEE_GENERATION = OTHER_PERSON, OTHER_PERSONS_COMPONENT, OTHER_KEY, 1
PENDING_PERSON = named_uuid("pending person")
PENDING_RETIRED = named_uuid("pending person's retired component")
PENDING_NEW = named_uuid("pending person's new component")
PENDING_KEY, PENDING_GENERATION = "pq pending person", 2

DIRECT_REPORT_CASE = "an account statement: a report of a direct row given by an earlier-files grant"
GRANT_CASE = "a wrap write: an earlier-files grant to a person with an active component"
PENDING_GRANT_CASE = "a wrap write: an earlier-files grant to a pending person"
DIRECT_REGRANT_CASE = "a wrap write: the re-grant of a pending person's earlier-files grant"
GRANT_WRAP = "the direct vault's epoch 3 for the person with an active component"
REGRANT_WRAPS = {3: "the direct vault's epoch 3 for the pending person's new component",
                 4: "the direct vault's epoch 4 for the pending person's new component"}


def direct_wrap(name: str, recipient: str, key_name: str, generation: int, epoch: int) -> dict:
    ctx = v3.Context("vault", DIRECT_VAULT, "user", recipient, v3.KEY_SUITE_HYBRID, generation, epoch)
    return {"name": name, **wrap_case(name, "direct", key_name, ctx,
                                      pr.named_bytes(f"data key of epoch {epoch} of the direct vault", 32))}


def grant_wrap() -> dict:
    return direct_wrap(GRANT_WRAP, GRANTEE, GRANTEE_KEY, GRANTEE_GENERATION, GRANTED_EPOCHS[0])


def regrant_wraps() -> list:
    return [direct_wrap(REGRANT_WRAPS[e], PENDING_PERSON, PENDING_KEY, PENDING_GENERATION, e) for e in (3, 4)]


def _direct_row(wrap: dict, component: str) -> dict:
    ctx = wrap["context"]
    return {"row_id": named_uuid(f"row of {wrap['name']}"), "kind": "direct", "epoch": ctx["epoch"],
            "recipient_id": ctx["recipient_id"], "component": component, "blob": io.hexjoin(wrap["wrap"])}


def _direct_stored_row(wrap: dict, component: str) -> dict:
    row = _direct_row(wrap, component)
    return {"row_id": row["row_id"], "vault_id": DIRECT_VAULT, "kind": "direct", "epoch": row["epoch"],
            "recipient_id": row["recipient_id"], "component": component, "wrap_case": wrap["name"],
            "wrap_sha256": io.hexval(hashlib.sha256(row["blob"]).digest())}


def direct_vault_entry(*, members: dict, components: list, grants=(), rows=(), v3_only=DIRECT_EPOCH,
                       retirement=DIRECT_EPOCH, index_holders=None, verified=None) -> dict:
    """The direct vault as a vector holds it: its epochs and retirement columns, its proof key, its managers, each
    person's active key rows by epoch, the components, the recorded earlier-files grants and the stored rows; and,
    only when it has them, each person's name-index versions and the verified rows."""
    scalar = pr.named_scalar("proof key of the direct vault's current epoch")
    entry = {"vault_id": DIRECT_VAULT, "mode": "direct", "dek_epoch": DIRECT_EPOCH, "team_epoch": DIRECT_TEAM_EPOCH,
             "retirement_epoch": retirement, "v3_only_epoch": v3_only, "verifier_scalar": io.hexval(scalar),
             "verifier_point": io.hexval(kp.point(_pem_of_scalar(scalar))), "managers": [PERSON],
             "members": [{"person_id": p, "epochs": list(e)} for p, e in members.items()],
             "person_components": [{"component_id": c, "person_id": p, "status": s} for c, p, s in components],
             "grants": [{"recipient_id": r, "epochs": list(e), "at_epoch": a} for r, e, a in grants],
             "rows": list(rows)}
    if index_holders is not None:
        entry["index_holders"] = [{"person_id": p, "versions": list(v)} for p, v in index_holders.items()]
    if verified is not None:
        entry["verified"] = [{"kind": k, "epoch": e, "recipient_id": r, "component": c} for k, e, r, c in verified]
    return entry


def before_grant(**changes) -> dict:
    """Before the grants: each recipient holds the row of epoch 4 the share gave; the pending person's only
    component is retired."""
    values = {"members": {PERSON: [1, 2, 3, 4], GRANTEE: [4], PENDING_PERSON: [4]},
              "components": [(COMPONENT, PERSON, "active"), (GRANTEE_COMPONENT, GRANTEE, "active"),
                             (PENDING_RETIRED, PENDING_PERSON, "retired")]}
    values.update(changes)
    return direct_vault_entry(**values)


def after_grant(**changes) -> dict:
    """After both grants, and after the pending person made a new component: their key rows at epoch 3, both
    grants recorded, and the wrap the first grant wrote."""
    values = {"members": {PERSON: [1, 2, 3, 4], GRANTEE: [3, 4], PENDING_PERSON: [3, 4]},
              "components": [(COMPONENT, PERSON, "active"), (GRANTEE_COMPONENT, GRANTEE, "active"),
                             (PENDING_RETIRED, PENDING_PERSON, "retired"), (PENDING_NEW, PENDING_PERSON, "active")],
              "grants": [(GRANTEE, GRANTED_EPOCHS, DIRECT_EPOCH), (PENDING_PERSON, GRANTED_EPOCHS, DIRECT_EPOCH)],
              "rows": [_direct_stored_row(grant_wrap(), GRANTEE_COMPONENT)]}
    values.update(changes)
    return direct_vault_entry(**values)


def direct_cases() -> list:
    vault = after_grant()
    granted = grant_wrap()
    regrant = regrant_wraps()
    grant_body = pr.earlier_files_grant_body(DIRECT_VAULT, GRANTEE, GRANTED_EPOCHS,
                                             [_direct_row(granted, GRANTEE_COMPONENT)])
    pending_body = pr.earlier_files_grant_body(DIRECT_VAULT, PENDING_PERSON, GRANTED_EPOCHS, [])
    regrant_body = pr.wrap_write_body(DIRECT_VAULT, [_direct_row(w, PENDING_NEW) for w in regrant])
    return [
        statement_case(DIRECT_REPORT_CASE, "verified", GRANTEE, vault=vault, component=GRANTEE_COMPONENT,
                       vault_id=DIRECT_VAULT, rows=_report_rows([r["row_id"] for r in vault["rows"]], vault["rows"])),
        wrap_write_case(GRANT_CASE, "earlier-files grant", grant_body, [], before_grant(), wraps=[granted]),
        wrap_write_case(PENDING_GRANT_CASE, "earlier-files grant", pending_body, [], before_grant(), wraps=[]),
        wrap_write_case(DIRECT_REGRANT_CASE, "re-grant", regrant_body, [], vault, wraps=regrant),
    ]


def _signed_write(name: str, base: dict, body: bytes, *, account=None) -> tuple:
    """A fresh 0x09 challenge for ``base``'s vault and a header with genuine MACs over ``body``."""
    account = account or base["account"]
    vault = base["vault"]
    pins = (vault["vault_id"], vault["dek_epoch"], vault["team_epoch"])
    challenge = proof_challenge_entry(name, pr.OP_WRAP_WRITE, account["person_id"], vault=True, pins=pins)
    macs = vault_proof(challenge, account, vault, body)[2]
    return challenge, kp.proof_header(challenge["challenge_id"], macs["identity"], macs["current-key"], None)


def pairing_refusals(cases_by_name: dict) -> list:
    """A report is never a wrap write, and a generation's two team components come together, with every row of the
    generation the vault holds, the current generation's classical one being the vault's team public key; an older
    one's is confirmed by its holders."""
    backfill, own = cases_by_name[BACKFILL_WRITE_CASE], cases_by_name[OWN_REPORT_CASE]
    team = cases_by_name[TEAM_REPORT_CASE]
    report = io.hexjoin(own["body"])
    out = []
    name = "a manager's verification report offered as a wrap write"
    challenge, header = _signed_write(name, backfill, report)
    out.append(proof_refusal(name, backfill, pr.REPORT_NOT_A_WRITE, challenge=challenge, body=report, header=header))
    name = "a verification report offered as a wrap write by a member who does not manage the vault"
    member = account_entry(backfill_member())
    challenge, header = _signed_write(name, backfill, report, account=member)
    out.append(proof_refusal(name, backfill, pr.NOT_A_MANAGER, challenge=challenge, account=member, body=report,
                             header=header))
    name = "a generation back-fill with the hybrid component of generation 2 and not its classical one"
    body = pr.wrap_write_body(VAULT, backfill_rows(), team_components(2, "team generation 2", CLASSICAL_KEYS[2])[:1])
    challenge, header = _signed_write(name, backfill, body)
    out.append(proof_refusal(name, backfill, pr.COMPONENTS_NOT_PAIRED, challenge=challenge, body=body, header=header))
    name = "a generation back-fill that does not name a row of generation 2 the vault holds"
    body = pr.wrap_write_body(VAULT, backfill_rows()[:1], team_components(2, "team generation 2", CLASSICAL_KEYS[2]))
    challenge, header = _signed_write(name, backfill, body)
    held = [stored_row_entry("epoch 5 team data key", "team", 5, 2, BACKFILL_TEAM)]
    out.append(proof_refusal(name, backfill, pr.ROWS_NOT_NAMED, challenge=challenge, body=body, header=header,
                             vault=proof_vault_entry(team_components=(3,), rows=held, classical={3: VERIFIER_KEY})))
    lost = proof_vault_entry(team_components=(3,), rows=[], classical={3: CLASSICAL_KEYS[3]}, version_2=CLASSICAL_KEYS)
    lost["version_2_team_epochs"] = [e for e in lost["version_2_team_epochs"] if e != 5]
    out.append(proof_refusal("a generation back-fill with the team data-key row of an epoch that lost its version-2 "
                             "wrap, while its generation keeps its version-2 value", backfill, pr.LOST_EPOCH_ROW,
                             vault=lost, header=".".join(backfill["header"])))
    name = "a back-fill whose current generation's classical key is not the vault's team public key"
    body = pr.wrap_write_body(VAULT, backfill_rows(), [*team_components(2, "team generation 2", CLASSICAL_KEYS[2]),
                                                       *team_components(3, "team", "not the team")])
    challenge, header = _signed_write(name, backfill, body)
    out.append(proof_refusal(name, backfill, pr.CLASSICAL_NOT_TEAM_KEY, challenge=challenge,
                             vault=proof_vault_entry(team_components=(), rows=[], classical={}), body=body,
                             header=header))
    wrong = proof_vault_entry(classical={2: "not the team", 3: VERIFIER_KEY})
    for name, base in (("a report of own rows when generation 2's classical component is not its version-2 key", own),
                       ("a team data-key row report when generation 2's classical component is not its version-2 key",
                        team)):
        out.append(proof_refusal(name, base, pr.CLASSICAL_NOT_CONFIRMED, vault=wrong, header=".".join(base["header"])))
    out.append(proof_refusal("a report of rows of a generation that has no classical component", own,
                             pr.CLASSICAL_NOT_CONFIRMED, vault=proof_vault_entry(classical={3: VERIFIER_KEY}),
                             header=".".join(own["header"])))
    return out


def direct_refusals(cases_by_name: dict) -> list:
    report, grant = cases_by_name[DIRECT_REPORT_CASE], cases_by_name[GRANT_CASE]
    regrant, backfill = cases_by_name[DIRECT_REGRANT_CASE], cases_by_name[BACKFILL_WRITE_CASE]
    members = {PERSON: [1, 2, 3, 4], GRANTEE: [3, 4], PENDING_PERSON: [3, 4]}
    out = [
        proof_refusal("an earlier-files grant of an epoch the manager does not hold", grant, pr.WRITER_NOT_HOLDER,
                      vault=before_grant(members={PERSON: [4], GRANTEE: [4], PENDING_PERSON: [4]}),
                      header=".".join(grant["header"])),
        proof_refusal("an earlier-files grant on a vault whose current epoch is not version-3 only", grant,
                      pr.NOT_V3_ONLY, vault=before_grant(v3_only=None, retirement=None),
                      header=".".join(grant["header"])),
        proof_refusal("a re-grant of an epoch the recorded grant does not name, though a row of it is active",
                      regrant, pr.OUTSIDE_GRANT,
                      vault=after_grant(members={**members, PENDING_PERSON: [2, 3, 4]},
                                        grants=[(GRANTEE, GRANTED_EPOCHS, DIRECT_EPOCH),
                                                (PENDING_PERSON, [2], DIRECT_EPOCH)]),
                      header=".".join(regrant["header"])),
        proof_refusal("a re-grant to a person removed after their earlier-files grant", regrant, pr.NOT_HELD,
                      vault=after_grant(members={PERSON: [1, 2, 3, 4], GRANTEE: [3, 4]}),
                      header=".".join(regrant["header"])),
        proof_refusal("a report of a direct row at an epoch the reporter no longer holds", report, pr.NOT_REPORTABLE,
                      vault=after_grant(members={**members, GRANTEE: [4]}), header=".".join(report["header"])),
    ]
    name = "an earlier-files grant that leaves out the wrap of a person with an active component"
    body = pr.earlier_files_grant_body(DIRECT_VAULT, GRANTEE, GRANTED_EPOCHS, [])
    challenge, header = _signed_write(name, grant, body)
    out.append(proof_refusal(name, grant, pr.GRANT_ROWS_DIFFER, challenge=challenge, body=body, header=header))
    name = "an earlier-files grant on a vault in Team mode"
    body = pr.earlier_files_grant_body(VAULT, backfill_member(), [5], [])
    challenge, header = _signed_write(name, backfill, body)
    out.append(proof_refusal(name, backfill, pr.GRANT_NOT_OFFERED, challenge=challenge, body=body, header=header))
    return out


# --------------------------------------------------------------------------------------------------------------
# Failure reports, name-index rows, link tokens, and which rows count at retirement (v3, 10.1 and 16.1)
# --------------------------------------------------------------------------------------------------------------

FAILURE_CASE = "an account statement: a failure report of a row whose generation keeps its version-2 form"
PROTECTED_REPORT_CASE = "an account statement: a report once no version-2 value of the team key is left"
INDEX_WRITE_CASE = "a wrap write: a name-index row to a member who holds the name-index key"
INDEX_REPORT_CASE = "an account statement: a report of a name-index row"
LINK_WRAP_CASE = "an account statement: a link token's wrap, sealed to its owner's active component"
LINK_REPORT_CASE = "an account statement: the owner's report of a link token's wrap"
INDEX_VERSION = 2
INDEX_WRAP = "the direct vault's name-index key of version 2 for the person with an active component"
LINK_ID = named_uuid("a file link of the person")
LINK_WRAP = "the token of the person's file link"
LINK_WRAP_OTHER = "the token of the person's file link, sealed to their retired component"
LINK_TOKEN = "the token of a file link"


def index_wrap() -> dict:
    ctx = v3.Context("vault", DIRECT_VAULT, "user", GRANTEE, v3.KEY_SUITE_HYBRID, GRANTEE_GENERATION, INDEX_VERSION)
    return {"name": INDEX_WRAP, **wrap_case(INDEX_WRAP, "index", GRANTEE_KEY, ctx,
                                            pr.named_bytes("name-index key of version 2 of the direct vault", 32))}


def link_wrap(name: str = LINK_WRAP, key_name: str = PERSON_KEY, generation: int = GENERATION) -> dict:
    """The token of the person's file link, sealed to a component of theirs: the link kind ``share`` names the
    subject type ``file-link`` of the wrap's context (v3, 5.2)."""
    ctx = v3.Context("file-link", LINK_ID, "user", PERSON, v3.KEY_SUITE_HYBRID, generation, 0)
    token = base64.urlsafe_b64encode(pr.named_bytes(LINK_TOKEN, 32)).rstrip(b"=")
    v3.check_plaintext(v3.WRAPS["linktoken"], token, 0)
    return {"name": name, **wrap_case(name, "linktoken", key_name, ctx, token)}


def _index_row(component: str = GRANTEE_COMPONENT) -> dict:
    wrap = index_wrap()
    return {"row_id": named_uuid("row of " + INDEX_WRAP), "kind": "index", "epoch": INDEX_VERSION,
            "recipient_id": GRANTEE, "component": component, "blob": io.hexjoin(wrap["wrap"])}


def _index_stored_row() -> dict:
    row = _index_row()
    return {"row_id": row["row_id"], "vault_id": DIRECT_VAULT, "kind": "index", "epoch": INDEX_VERSION,
            "recipient_id": GRANTEE, "component": GRANTEE_COMPONENT, "wrap_case": INDEX_WRAP,
            "wrap_sha256": io.hexval(hashlib.sha256(row["blob"]).digest())}


def index_vault(holders=None, **changes) -> dict:
    """The direct vault after the grants, with its name-index key at version 2 held by the manager and the grantee
    (unless ``holders`` names others)."""
    return after_grant(index_holders={PERSON: [INDEX_VERSION], GRANTEE: [INDEX_VERSION]} if holders is None
                       else holders, **changes)


def links(owner: str = PERSON, kind: str = "file-link", wrap_sha256=None) -> list:
    entry = {"link_id": LINK_ID, "owner": owner, "link_kind": kind}
    if wrap_sha256 is not None:
        entry["wrap_sha256"] = io.hexval(wrap_sha256)
    return [entry]


def _link_sha256() -> bytes:
    return hashlib.sha256(io.hexjoin(link_wrap()["wrap"])).digest()


def report_cases() -> list:
    vault = proof_vault_entry(classical=CLASSICAL_KEYS)
    rows = [r["row_id"] for r in vault["rows"]]
    member = backfill_member()
    protected = proof_vault_entry(classical=CLASSICAL_KEYS, version_2={})
    index_rows = index_vault(rows=[_direct_stored_row(grant_wrap(), GRANTEE_COMPONENT), _index_stored_row()])
    wrap = link_wrap()
    return [
        statement_case(FAILURE_CASE, "failed", member, vault=vault, vault_id=VAULT,
                       rows=_report_rows(rows[1:2], vault["rows"])),
        statement_case(PROTECTED_REPORT_CASE, "verified", member, vault=protected, vault_id=VAULT,
                       rows=_report_rows(rows[:2], protected["rows"])),
        wrap_write_case(INDEX_WRITE_CASE, "name-index row", pr.wrap_write_body(DIRECT_VAULT, [_index_row()]), [],
                        index_vault(), wraps=[index_wrap()]),
        statement_case(INDEX_REPORT_CASE, "verified", GRANTEE, vault=index_rows, component=GRANTEE_COMPONENT,
                       vault_id=DIRECT_VAULT, rows=_report_rows([index_rows["rows"][1]["row_id"]], index_rows["rows"])),
        statement_case(LINK_WRAP_CASE, "link-wrap", PERSON, links=links(), wraps=[wrap], link_id=LINK_ID,
                       link_kind="file-link", blob=io.hexjoin(wrap["wrap"])),
        statement_case(LINK_REPORT_CASE, "verified-link", PERSON, links=links(wrap_sha256=_link_sha256()),
                       link_id=LINK_ID, wrap_sha256=_link_sha256().hex()),
    ]


def _signed_statement(name: str, base: dict, body: bytes, *, account=None) -> tuple:
    """A fresh 0x08 challenge for the caller and a header with a genuine identity MAC over ``body``."""
    account = account or base["account"]
    challenge = proof_challenge_entry(name, pr.OP_ACCOUNT_STATEMENT, account["person_id"], vault=False)
    mac = statement_proof(challenge, account, body)[2]
    return challenge, kp.proof_header(challenge["challenge_id"], mac, None, None)


def _with_state(row: dict, **state) -> dict:
    """A stored row with its state: ``created_by``, ``verified_by`` (present when it is verified; null when that
    account is deleted) and ``failed_by``."""
    out = dict(row)
    out.update({k: v for k, v in state.items() if k != "failed_by" or v})
    return out


def failure_refusals(by_name: dict) -> list:
    failed, own, team = by_name[FAILURE_CASE], by_name[OWN_REPORT_CASE], by_name[TEAM_REPORT_CASE]
    member = backfill_member()
    header = ".".join(failed["header"])
    vault = failed["vault"]
    target = json.loads(io.hexjoin(failed["body"]))["rows"][0]["row_id"]

    def rows_with(**state):
        return [_with_state(r, **state) if r["row_id"] == target else r for r in vault["rows"]]

    out = [
        proof_refusal("a failure report once no version-2 value of the row's generation is left", failed,
                      pr.FAILURE_RECORDED, vault=proof_vault_entry(classical=CLASSICAL_KEYS, version_2={}),
                      header=header),
        proof_refusal("a failure report of a verified row", failed, pr.ROW_VERIFIED,
                      vault={**vault, "rows": rows_with(verified_by=member)}, header=header),
        proof_refusal("a second failure report by the same person on a row they reported failed", failed,
                      pr.FAILURE_REPORT_OPEN, vault={**vault, "rows": rows_with(failed_by=[member])}, header=header),
        proof_refusal("a failure report by a person who has their limit of open failure reports", failed,
                      pr.FAILURE_REPORT_LIMIT,
                      account={**failed["account"], "open_failure_reports": pr.OPEN_FAILURE_REPORTS}, header=header),
        proof_refusal("a failure report by a person who no longer holds the row's generation", failed,
                      pr.NOT_REPORTABLE, vault=proof_vault_entry(classical=CLASSICAL_KEYS, holders=[
                          {"person_id": PERSON, "generations": [2, 3]}, {"person_id": member, "generations": [2]}]),
                      header=header),
    ]
    name = "a failure report of a row of another vault"
    body = pr.statement_body("failed", vault_id=DIRECT_VAULT, rows=json.loads(io.hexjoin(failed["body"]))["rows"])
    challenge, signed = _signed_statement(name, failed, body)
    out.append(proof_refusal(name, failed, pr.NOT_REPORTABLE, challenge=challenge, body=body, header=signed))
    failed_rows = json.loads(io.hexjoin(failed["body"]))["rows"]
    name = "a failure report that names another epoch for a row"
    body = pr.statement_body("failed", vault_id=VAULT,
                             rows=[{**failed_rows[0], "epoch": failed_rows[0]["epoch"] + 1}, *failed_rows[1:]])
    challenge, signed = _signed_statement(name, failed, body)
    out.append(proof_refusal(name, failed, pr.ROW_CHANGED, challenge=challenge, body=body, header=signed))
    # The browser's hash of the bytes it sent, where the server stored others: the report names no stored row.
    name = "a report naming the hash of the bytes the browser sent, where the server stored other bytes"
    sent = backfill_blob(SEALED_TO_CURRENT)
    rows = [{**r, "wrap_sha256": hashlib.sha256(sent).hexdigest()}
            for r in json.loads(io.hexjoin(team["body"]))["rows"]]
    body = pr.statement_body("verified", vault_id=VAULT, rows=rows)
    challenge, signed = _signed_statement(name, team, body)
    out.append(proof_refusal(name, team, pr.ROW_CHANGED, challenge=challenge, body=body, header=signed))
    # The rows of a report: a repeated row and a changed epoch, each under a genuine MAC.
    value = json.loads(io.hexjoin(own["body"]))
    name = "a report that names the same row twice"
    body = pr.statement_body("verified", vault_id=VAULT, rows=[value["rows"][0], value["rows"][0]])
    challenge, signed = _signed_statement(name, own, body)
    out.append(proof_refusal(name, own, pr.PROOF_MALFORMED, challenge=challenge, body=body, header=signed))
    name = "a report that names another epoch for a row"
    body = pr.statement_body("verified", vault_id=VAULT, rows=[{**value["rows"][0], "epoch": 3}, value["rows"][1]])
    challenge, signed = _signed_statement(name, own, body)
    out.append(proof_refusal(name, own, pr.ROW_CHANGED, challenge=challenge, body=body, header=signed))
    return out


def kit_refusals(by_name: dict) -> list:
    kit = by_name[KIT_CASE]
    out = []
    name = "a kit acknowledgement that names no component"
    body = pr.statement_body("kit-acknowledged", component_ids=[])
    challenge, header = _signed_statement(name, kit, body)
    out.append(proof_refusal(name, kit, pr.PROOF_MALFORMED, challenge=challenge, body=body, header=header))
    name = "a kit acknowledgement naming the person's own component that is still pending-pop"
    account = {**kit["account"], "components": [*kit["account"]["components"],
                                                {"component_id": SECOND_COMPONENT, "status": "pending-pop"}]}
    body = pr.statement_body("kit-acknowledged", component_ids=[SECOND_COMPONENT])
    challenge, header = _signed_statement(name, kit, body, account=account)
    out.append(proof_refusal(name, kit, pr.NOT_OWN_COMPONENT, challenge=challenge, account=account, body=body,
                             header=header))
    return out


def protected_refusals(by_name: dict) -> list:
    """While a generation keeps its version-2 value, the classical component is compared with it; the same report
    with that value kept and a wrong component is refused."""
    protected = by_name[PROTECTED_REPORT_CASE]
    return [proof_refusal("the same report while generation 2 keeps its version-2 value, its classical component "
                          "being another key", protected, pr.CLASSICAL_NOT_CONFIRMED,
                          vault=proof_vault_entry(classical={2: "not the team", 3: VERIFIER_KEY}),
                          header=".".join(protected["header"]))]


def index_refusals(by_name: dict) -> list:
    write, report = by_name[INDEX_WRITE_CASE], by_name[INDEX_REPORT_CASE]
    regrant = by_name[DIRECT_REGRANT_CASE]
    header, report_header = ".".join(write["header"]), ".".join(report["header"])
    out = [
        proof_refusal("a name-index row written by a manager without a name-index row of their own", write,
                      pr.WRITER_NOT_HOLDER, vault=index_vault({GRANTEE: [INDEX_VERSION]}), header=header),
        proof_refusal("a name-index row to a member without a name-index row", write, pr.NOT_HELD,
                      vault=index_vault({PERSON: [INDEX_VERSION]}), header=header),
        proof_refusal("a name-index row over a verified one", write, pr.VERIFIED_ROW_KEPT,
                      vault=index_vault(verified=[("index", INDEX_VERSION, GRANTEE, GRANTEE_COMPONENT)]),
                      header=header),
        proof_refusal("a report of a name-index row by a person without an active name-index row", report,
                      pr.NOT_REPORTABLE, vault={**report["vault"], "index_holders": [
                          {"person_id": PERSON, "versions": [INDEX_VERSION]}]}, header=report_header),
        proof_refusal("a re-grant over a verified row", regrant, pr.VERIFIED_ROW_KEPT,
                      vault=after_grant(verified=[("direct", 3, PENDING_PERSON, PENDING_NEW)]),
                      header=".".join(regrant["header"])),
    ]
    name = "a name-index row sealed to the manager's component, addressed to the member"
    body = pr.wrap_write_body(DIRECT_VAULT, [_index_row(COMPONENT)])
    challenge, signed = _signed_write(name, write, body)
    out.append(proof_refusal(name, write, pr.NOT_RECIPIENTS_COMPONENT, challenge=challenge, body=body, header=signed))
    return out


def link_refusals(by_name: dict) -> list:
    wrap, report = by_name[LINK_WRAP_CASE], by_name[LINK_REPORT_CASE]
    header, report_header = ".".join(wrap["header"]), ".".join(report["header"])
    pending = {**wrap["account"], "components": [{"component_id": COMPONENT, "status": "pending-pop"}]}
    out = [
        proof_refusal("a link token's wrap for a link of another person", wrap, pr.NOT_LINK_OWNER,
                      links=links(owner=OTHER_PERSON), header=header),
        proof_refusal("a link token's wrap naming another kind than the link's", wrap, pr.NO_SUCH_ROW,
                      links=links(kind="note-link"), header=header),
        proof_refusal("a link token's wrap by an owner without an active component", wrap, pr.COMPONENT_NOT_ACTIVE,
                      account=pending, header=header),
        proof_refusal("a link token's report naming other bytes than the stored wrap", report, pr.ROW_CHANGED,
                      links=links(wrap_sha256=hashlib.sha256(io.hexjoin(index_wrap()["wrap"])).digest()),
                      header=report_header),
        proof_refusal("a link token's report for a link of another person", report, pr.NOT_LINK_OWNER,
                      links=links(owner=OTHER_PERSON, wrap_sha256=_link_sha256()), header=report_header),
        proof_refusal("a link token's wrap for a link that does not exist", wrap, pr.NOT_LINK_OWNER, links=[],
                      header=header),
    ]
    name = "a link token's wrap whose blob is a name-index wrap"
    body = pr.statement_body("link-wrap", link_id=LINK_ID, link_kind="file-link",
                             blob=io.hexjoin(index_wrap()["wrap"]))
    challenge, signed = _signed_statement(name, wrap, body)
    out.append(proof_refusal(name, wrap, pr.NOT_THE_SUITES_HEADER, challenge=challenge, body=body, header=signed))
    # A kind no link has, even where the link names it (the internal share's word, which has no token): malformed
    # before any link is looked up.
    name = "a link token's wrap naming a kind that is not note-link, file-link or upload-link"
    body = pr.statement_body("link-wrap", link_id=LINK_ID, link_kind="share", blob=io.hexjoin(link_wrap()["wrap"]))
    challenge, signed = _signed_statement(name, wrap, body)
    out.append(proof_refusal(name, wrap, pr.PROOF_MALFORMED, links=links(kind="share"), challenge=challenge,
                             body=body, header=signed))
    out.append(proof_refusal("a link token's report for a link with no stored wrap", report, pr.NO_SUCH_ROW,
                             links=links(), header=report_header))
    return out


def link_open() -> dict:
    """A link token's wrap the server takes (it cannot see which key a blob is sealed to), sealed to the owner's
    retired component: the owner's read-back, with their active component, does not open it, so no report is
    sent."""
    other = link_wrap(LINK_WRAP_OTHER, OTHER_KEY, 2)
    blob = io.hexjoin(other["wrap"])
    ctx = v3.Context("file-link", LINK_ID, "user", PERSON, v3.KEY_SUITE_HYBRID, GENERATION, 0)
    try:
        v3.open_wrap("linktoken", 0x0242, blob, ctx, _key(PERSON_KEY), stored_public_key=_key(PERSON_KEY).public_key)
        raise AssertionError("it opened")
    except v3.Refused as refused:
        answer, step = refused.answer, refused.step
    return {"name": "a link token's wrap sealed to the owner's retired component, read back with the active one",
            "kind": "link-open", "case": LINK_WRAP_CASE, "sealed_to": SECOND_COMPONENT, "opened_with": COMPONENT,
            "wrap": other["wrap"], "answer": answer, "step": step}


def survivor_refusals(by_name: dict) -> list:
    """Requests that each hold one rule the other vectors leave untested."""
    backfill, grant = by_name[BACKFILL_WRITE_CASE], by_name[GRANT_CASE]
    member = backfill_member()
    out = []
    name = "a back-fill whose current-key MAC was made with the identity key"
    macs = vault_proof(backfill["challenge"], backfill["account"], backfill["vault"], io.hexjoin(backfill["body"]))[2]
    header = kp.proof_header(backfill["challenge"]["challenge_id"], macs["identity"],
                             macs["identity key, current-key label"], None)
    out.append(proof_refusal(name, backfill, pr.PROOF_FAILED, header=header))
    out.append(proof_refusal("a back-fill of generation 2's components by a manager who holds only generation 3",
                             backfill, pr.COMPONENT_REFUSED,
                             vault={**backfill["vault"], "holders": [{"person_id": PERSON, "generations": [3]},
                                                                     {"person_id": member, "generations": [2, 3]}]},
                             header=".".join(backfill["header"])))
    out.append(proof_refusal("an earlier-files grant to a person without a key row at the current epoch", grant,
                             pr.NOT_HELD, vault=before_grant(members={PERSON: [1, 2, 3, 4], GRANTEE: [],
                                                                      PENDING_PERSON: [4]}),
                             header=".".join(grant["header"])))
    name = "an earlier-files grant that names the current epoch, with its wrap"
    current = direct_wrap("the direct vault's epoch 4 for the person with an active component", GRANTEE, GRANTEE_KEY,
                          GRANTEE_GENERATION, DIRECT_EPOCH)
    body = pr.earlier_files_grant_body(DIRECT_VAULT, GRANTEE, [*GRANTED_EPOCHS, DIRECT_EPOCH],
                                       [_direct_row(grant_wrap(), GRANTEE_COMPONENT),
                                        _direct_row(current, GRANTEE_COMPONENT)])
    challenge, header = _signed_write(name, grant, body)
    out.append(proof_refusal(name, grant, pr.NO_SUCH_EPOCH, challenge=challenge, body=body, header=header))
    own = by_name[OWN_REPORT_CASE]
    first = json.loads(io.hexjoin(own["body"]))["rows"][0]["row_id"]
    rows = [{**r, "kind": "direct"} if r["row_id"] == first else r for r in own["vault"]["rows"]]
    out.append(proof_refusal("a report of a row of a kind a Team vault does not hold", own, pr.NOT_REPORTABLE,
                             vault={**own["vault"], "rows": rows}, header=".".join(own["header"])))
    return out


def later_stores() -> list:
    """A back-filled row by a writer who does not manage the vault, decided by the store rule alone (operation 0x09
    refuses such a writer before it), and a team private-key row whose recipient no longer holds its generation."""
    member = backfill_member()
    return [backfill_store("a back-fill by a writer who holds generation 2 but does not manage the vault",
                           BACKFILL_LIST, _write("teampriv"), pr.WRITER_NOT_HOLDER, backfill_vault(managers=[]))]


def later_counts() -> list:
    member = backfill_member()
    holds_three = [{"person_id": PERSON, "generations": [2, 3]}, {"person_id": member, "generations": [3]}]
    return [backfill_count("a team private-key row of generation 2 whose recipient holds only generation 3",
                           "teampriv", 2, member, MEMBER_COMPONENT, False, backfill_vault(holders=holds_three))]


# Which rows count as verified, read at retirement. The vault of the reports, its three rows written by the person
# of the proof of possession, who also wrote both generations' components; the member holds both generations.
OWN_LIST = "row generation 2 list of the back-fill's writer"


def counted_vault(*, rows=None, holders=None, classical=CLASSICAL_KEYS, member_status="active", **state) -> dict:
    """The vault with each row's state. ``state`` gives a row label (``list2``, ``list3``, ``team5``, ``own2``) to
    its state; by default the three rows of the reports are verified by the member and the writer's own row is
    absent."""
    member = backfill_member()
    base = {r["row_id"]: r for r in stored_rows()}
    labels = dict(zip(("list2", "list3", "team5"), base))
    own = {"row_id": named_uuid(OWN_LIST), "vault_id": VAULT, "kind": "teampriv", "epoch": 2, "recipient_id": PERSON,
           "component": COMPONENT,
           "wrap_sha256": io.hexval(hashlib.sha256(pr.named_bytes(OWN_LIST, 32)).digest())}
    chosen = {"list2": {"verified_by": member}, "list3": {"verified_by": member}, "team5": {"verified_by": member}}
    chosen.update(state)
    out = []
    for label, values in chosen.items():
        if values is None:
            continue
        row = own if label == "own2" else base[labels[label]]
        out.append(_with_state(row, created_by=PERSON, **values))
    entry = proof_vault_entry(rows=out if rows is None else rows, holders=holders, classical=classical)
    entry["person_components"] = [{"component_id": MEMBER_COMPONENT, "person_id": member, "status": member_status},
                                  {"component_id": COMPONENT, "person_id": PERSON, "status": "active"}]
    entry["component_writers"] = [{"generation": 2, "person_id": PERSON}, {"generation": 3, "person_id": PERSON}]
    return entry


def _label_row(entry: dict, label: str) -> str:
    kinds = {"list2": ("teampriv", 2, backfill_member()), "list3": ("teampriv", 3, backfill_member()),
             "team5": ("team", 5), "own2": ("teampriv", 2, PERSON)}
    want = kinds[label]
    (row,) = [r for r in entry["rows"] if (r["kind"], r["epoch"], *([r["recipient_id"]] if len(want) == 3 else []))
              == want]
    return row["row_id"]


def second_holder(name: str, label: str, counts: bool, **vault) -> dict:
    entry = counted_vault(**vault)
    row_id = _label_row(entry, label)
    vault_obj = proof_vault(entry)
    assert pr.counts_as_verified(vault_obj, vault_obj.rows[row_id]) is counts, name
    return {"name": name, "kind": "second-holder", "vault": entry, "row_id": row_id,
            "answer": "counts" if counts else "does-not-count"}


def confirmed(name: str, generation: int, value: bool, entry=None, **vault) -> dict:
    entry = counted_vault(**vault) if entry is None else entry
    assert pr.components_confirmed(proof_vault(entry), generation) is value, name
    return {"name": name, "kind": "components", "vault": entry, "generation": generation,
            "answer": "confirmed" if value else "not-confirmed"}


def retirement(name: str, answer: str, entry: dict) -> dict:
    assert pr.retirement_decision(proof_vault(entry)) == answer, name
    return {"name": name, "kind": "retirement", "vault": entry, "answer": answer}


REWRITTEN = "the team data-key row of epoch 5, written again"


def counting_refusals() -> list:
    member = backfill_member()
    only_writer = [{"person_id": PERSON, "generations": [2, 3]}, {"person_id": member, "generations": [3]}]
    writer_only_two = {"verified_by": PERSON}
    out = [
        second_holder("a team data-key row verified by a holder of its generation who did not write it", "team5", True),
        second_holder("a team data-key row verified only by its writer, while another person holds its generation",
                      "team5", False, team5=writer_only_two),
        second_holder("a team data-key row verified by its writer, now the only holder of its generation", "team5",
                      True, team5=writer_only_two, holders=only_writer),
        second_holder("a team data-key row verified by a person who no longer holds its generation", "team5", False,
                      holders=only_writer),
        second_holder("a team data-key row whose verifier's account was deleted", "team5", False,
                      team5={"verified_by": None}),
        second_holder("a team private-key row its recipient verified, beside its generation's confirmed components",
                      "list2", True),
        second_holder("a team private-key row verified by a person other than its recipient", "list2", False,
                      list2=writer_only_two),
        second_holder("a team private-key row its recipient verified, its generation having no classical component",
                      "list2", False, classical={3: VERIFIER_KEY}),
        second_holder("a team data-key row a holder verified, with another person's failure report open on it",
                      "team5", False, team5={"verified_by": member, "failed_by": [PERSON]}),
        second_holder("a team private-key row verified by another person, beside confirmed components", "own2",
                      False, own2={"verified_by": member}),
        second_holder("a team private-key row its recipient verified, who no longer holds its generation", "own2",
                      False, own2=writer_only_two, holders=[{"person_id": PERSON, "generations": [3]},
                                                            {"person_id": member, "generations": [2, 3]}]),
        confirmed("generation 2's components, confirmed by a holder other than the back-fill's writer", 2, True),
        confirmed("generation 2's components, where only the writer verified their own row and another holds it", 2,
                  False, list2={}, own2=writer_only_two),
        confirmed("generation 2's components, where the writer, the only holder now, verified their own row", 2,
                  True, list2={}, own2=writer_only_two, holders=only_writer),
        confirmed("generation 2's components, where the confirming row's component was retired since", 2, False,
                  member_status="retired"),
        confirmed("generation 2's components, with no classical component stored", 2, False,
                  classical={3: VERIFIER_KEY}),
        confirmed("generation 2's components, where its team private-key row was verified by another person", 2,
                  False, list2=writer_only_two),
        confirmed("generation 2's components, where the confirming row has a failure report open", 2, False,
                  list2={"verified_by": member, "failed_by": [member]}),
    ]
    retired = counted_vault()
    retired["team_components"] = [{**c, "status": "retired"} if c["generation"] == 2 else c
                                  for c in retired["team_components"]]
    out.append(confirmed("generation 2's components, where its hybrid component was retired", 2, False, retired))
    opened = counted_vault(team5={"failed_by": [member]})
    (team_row,) = [r for r in opened["rows"] if r["kind"] == "team"]
    opened_vault = proof_vault(opened)
    rewritten = pr.rewrite_row(opened_vault, opened_vault.rows[team_row["row_id"]], PERSON,
                               hashlib.sha256(pr.named_bytes(REWRITTEN, 32)).digest())
    again = [r if r["kind"] != "team" else _with_state(
        {k: v for k, v in r.items() if k not in ("failed_by", "verified_by", "wrap_case")},
        wrap_sha256=io.hexval(rewritten.wrap_sha256), created_by=rewritten.created_by) for r in opened["rows"]]
    verified_again = [r if r["kind"] != "team" else _with_state(r, verified_by=member) for r in again]
    out += [
        retirement("a vault whose every row counts and whose generations' components are confirmed",
                   pr.RETIREMENT_ALLOWED, every_row(counted_vault())),
        retirement("a vault with an open failure report on a row", pr.OPEN_FAILURE, opened),
        retirement("the same vault after a manager wrote that row again", pr.ROW_NOT_VERIFIED,
                   counted_vault(rows=again)),
        retirement("the same vault after a holder who did not write it verified the new row", pr.RETIREMENT_ALLOWED,
                   every_row(counted_vault(rows=verified_again))),
        retirement("a vault whose team data-key row was verified only by its writer while another holds it",
                   pr.ROW_NOT_VERIFIED, counted_vault(team5=writer_only_two)),
        retirement("a vault whose generations have no verified team private-key row", pr.COMPONENTS_NOT_CONFIRMED,
                   counted_vault(list2=None, list3=None)),
    ]
    # Generation 3's version-2 value is already gone: its unverified row holds nothing back.
    gone = counted_vault(list3={})
    gone["version_2_team_keys"] = [k for k in gone["version_2_team_keys"] if k["generation"] != 3]
    gone["version_2_team_epochs"] = [e for e in gone["version_2_team_epochs"] if BACKFILL_EPOCHS[e] != 3]
    out.append(retirement("a vault whose unverified row is of a generation with no version-2 value left",
                          pr.RETIREMENT_ALLOWED, every_row(gone)))
    return out + rows_present_retirement()


def rows_present_retirement() -> list:
    """16.1: every row retirement needs exists. Each vault is the one that is allowed with one row, or one
    holder's component, taken away, so a server that forgets one of these checks lets it through."""
    member = backfill_member()
    whole = every_row(counted_vault())

    def without(kind, epoch, recipient):
        return {**whole, "rows": [r for r in whole["rows"]
                                  if (r["kind"], r["epoch"], r["recipient_id"]) != (kind, epoch, recipient)]}
    no_component = every_row(counted_vault(holders=[{"person_id": PERSON, "generations": [2, 3]},
                                                    {"person_id": member, "generations": [2, 3]},
                                                    {"person_id": THIRD, "generations": [2, 3]}]))
    index = {**whole, "index_holders": [{"person_id": member, "versions": [INDEX_VERSION]}],
             "version_2_index": [INDEX_VERSION]}
    direct = _direct_replacement_vault(earlier={"verified_by": GRANTEE})
    rows = [_with_state({"row_id": named_uuid(f"row of the direct vault's epoch 3 for {who}"), "vault_id": DIRECT_VAULT,
                         "kind": "direct", "epoch": 3, "recipient_id": person, "component": component,
                         "wrap_sha256": _sha_of(f"the direct vault's epoch 3 for {who}")},
                        created_by=PERSON, verified_by=person)
            for person, component, who in ((PERSON, COMPONENT, "the person"),
                                           (PENDING_PERSON, PENDING_NEW, "the pending person"))]
    direct_whole = {**direct, "rows": direct["rows"] + rows}
    return [
        retirement("a direct vault whose every member has a counted row of each epoch that keeps a version-2 form",
                   pr.RETIREMENT_ALLOWED, direct_whole),
        retirement("the same direct vault without the person's row of epoch 3", pr.DIRECT_ROW_MISSING,
                   {**direct_whole, "rows": direct["rows"] + rows[1:]}),
        retirement("a vault without the team data-key row of epoch 7", pr.TEAM_ROW_MISSING,
                   without("team", 7, VAULT)),
        retirement("a vault without the back-fill writer's team private-key row of generation 3",
                   pr.TEAM_PRIVATE_ROW_MISSING, without("teampriv", 3, PERSON)),
        retirement("a vault with a holder of both generations who has no active component", pr.HOLDER_WITHOUT_COMPONENT,
                   no_component),
        retirement("a vault whose member holds a name-index key that keeps a version-2 form, without its row",
                   pr.INDEX_ROW_MISSING, index),
    ]


# Reports in order. A third holder of both generations, a second vault the member also holds a key of, and a
# person no longer in the vault. Each report-step vector applies its steps in order with the reference's own
# functions, and holds each step's answer, the rows after it and retirement's answer after it.
THIRD = named_uuid("third holder")
THIRD_COMPONENT = named_uuid("third holder's component")
SECOND_VAULT = named_uuid("second vault")
GONE_PERSON = named_uuid("a person no longer in the vault")
STEP_HOLDERS = [{"person_id": PERSON, "generations": [2, 3]}, {"person_id": THIRD, "generations": [2, 3]}]
NAMES_OF = {PERSON: "the back-fill's writer", THIRD: "the third holder"}
TEAM7 = "epoch 7 team data key"
TEAM8 = "epoch 8 team data key, of an epoch born version-3 only"
CLOSE_CASE = "an account statement: a manager's close of a failure report on a team data-key row"
REPLACING_WRITE_CASE = "a wrap write: a generation back-fill that replaces another manager's components"


def _sha_of(label: str) -> list:
    return io.hexval(hashlib.sha256(pr.named_bytes(label, 32)).digest())


def _team_row(epoch: int, label: str) -> dict:
    return {"row_id": named_uuid("row " + label), "vault_id": VAULT, "kind": "team", "epoch": epoch,
            "recipient_id": VAULT, "component": {5: 2, 7: 3, 8: 3}[epoch], "wrap_sha256": _sha_of(label)}


def step_vault(*, holders=None, team7=None, **state) -> dict:
    """The vault of the reports in order: the member, the back-fill's writer and a third holder each hold both
    generations; the member verified their two team private-key rows; ``team5`` and ``team7`` (the team data-key
    rows of epochs 5 and 7, written by the back-fill's writer) have the state given, by default verified by the
    member."""
    member = backfill_member()
    chosen = {"team5": {"verified_by": member}, **state}
    entry = counted_vault(holders=holders or [*STEP_HOLDERS, {"person_id": member, "generations": [2, 3]}],
                          **chosen)
    entry["rows"].append(_with_state(_team_row(7, TEAM7), created_by=PERSON,
                                     **({"verified_by": member} if team7 is None else team7)))
    entry["person_components"].append({"component_id": THIRD_COMPONENT, "person_id": THIRD, "status": "active"})
    return entry


def every_row(entry: dict) -> dict:
    """The vault with every row retirement needs (v3, 16.1) that it lacks: for each epoch among the version-2
    entries whose generation has a holder, its team data-key row, verified by the member, and for each such
    generation a team private-key row of each holder, sealed to their active component and verified by them; each
    added row written by the back-fill's writer. A positive vector's vault holds what the rule needs."""
    member = backfill_member()
    entry = {**entry, "rows": list(entry["rows"])}
    have = {(r["kind"], r["epoch"], r["recipient_id"]) for r in entry["rows"]}
    gens = {e["epoch"]: e["generation"] for e in entry["epoch_generations"]}
    holders = {h["person_id"]: set(h["generations"]) for h in entry["holders"]}
    active = {c["person_id"]: c["component_id"] for c in entry["person_components"] if c["status"] == "active"}
    kept = sorted({gens[e] for e in entry["version_2_team_epochs"] if any(gens[e] in g for g in holders.values())})
    for epoch in sorted(entry["version_2_team_epochs"]):
        if gens[epoch] in kept and ("team", epoch, VAULT) not in have:
            label = {5: "epoch 5 team data key", 7: TEAM7}[epoch]
            entry["rows"].append(_with_state(_team_row(epoch, label), created_by=PERSON, verified_by=member))
    for generation in kept:
        for person, held in sorted(holders.items()):
            if generation not in held or person not in active or ("teampriv", generation, person) in have:
                continue
            label = OWN_LIST if (person, generation) == (PERSON, 2) else \
                f"row generation {generation} list of {NAMES_OF.get(person, person)}"
            entry["rows"].append(_with_state(
                {"row_id": named_uuid(label), "vault_id": VAULT, "kind": "teampriv", "epoch": generation,
                 "recipient_id": person, "component": active[person], "wrap_sha256": _sha_of(label)},
                created_by=PERSON, verified_by=person))
    return entry


def _row_named(vaults: dict, row_id: str) -> pr.StoredRow:
    return pr.find_row(vaults, row_id)


def _step_account(vaults: dict, person: str) -> pr.ProofAccount:
    """The caller of a step: their components in every vault, and their reports, open or recorded, in every vault."""
    components = {c: s for v in vaults.values() for c, (p, s) in pr._person_components(v).items() if p == person}
    return pr.ProofAccount(person, "", components, sum(pr.report_count(v, person) for v in vaults.values()))


def _row_state(row: pr.StoredRow) -> dict:
    out = {"row_id": row.row_id, "wrap_sha256": io.hexval(row.wrap_sha256)}
    if row.created_by is not None:
        out["created_by"] = row.created_by
    if row.verified:
        out["verified_by"] = row.verified_by
    for name in ("failed_by", "recorded_by"):
        if getattr(row, name):
            out[name] = sorted(getattr(row, name))
    if row.closed:
        out["closed"] = [{"person_id": p, "wrap_sha256": io.hexval(s)} for p, s in sorted(row.closed)]
    if row.kept:
        out["kept"] = True
    return out


def run_step(vaults: dict, main: str, step: dict, limit: int) -> tuple:
    """One step: a statement (decided and applied by ``pr.apply_statement``), a manager's new write of a row
    (``pr.replacement_decision``, then ``pr.rewrite_row``), or a change of who holds what. Returns the answer (None
    for a change of holders) and the vaults after it."""
    if "statement" in step:
        rows = []
        for named in step["rows"]:
            stored = _row_named(vaults, named["row_id"])
            sha = io.hexjoin(named["wrap_sha256"]) if "wrap_sha256" in named else stored.wrap_sha256
            rows.append({"row_id": stored.row_id, "epoch": stored.epoch, "wrap_sha256": sha.hex()})
        values = {"vault_id": step.get("vault_id", main), "rows": rows}
        if step["statement"] == pr.CLOSE_STATEMENT:
            values["reporter_id"] = step["reporter_id"]
        body = pr.statement_body(step["statement"], **values)
        return pr.apply_statement(_step_account(vaults, step["person_id"]), vaults, body, limit=limit)
    vault = vaults[main]
    change = step["change"]
    if change == "rewrite":
        stored = vault.rows[step["row_id"]]
        answer = pr.replacement_decision(vault, stored, step["writer"])
        if answer == pr.BACKFILL_STORED:
            new = pr.rewrite_row(vault, stored, step["writer"], io.hexjoin(step["wrap_sha256"]))
            vault = replace(vault, rows={**vault.rows, new.row_id: new})
        return answer, {**vaults, main: vault}
    if change == "write":
        body = io.hexjoin(step["body"])
        answer = pr.write_decision(vault, step["writer"], body)
        if answer == pr.PROOF_ACCEPTED:
            vault = pr.store_write(vault, step["writer"], *_written(body))
        return answer, {**vaults, main: vault}
    if change == "remove":
        vault = pr.remove_member(vault, step["person_id"])
    elif change == "add":
        vault = pr.add_member(vault, step["person_id"], {g: step["key_row_id"] for g in step["generations"]})
    elif change == "switch-off":
        vault = pr.switch_off_generation(vault, step["person_id"], step["generation"])
    elif change == "switch-on":
        vault = pr.switch_on_generation(vault, step["person_id"], step["generation"])
    elif change == "new-component":
        vault = pr.add_component(vault, step["person_id"], step["component_id"])
    elif change == "stop-managing":
        vault = pr.stop_managing(vault, step["person_id"])
    elif change == "retire-old-epochs":
        vault = pr.retire_old_epochs(vault, step["lowest_in_use"])
    else:
        vault = pr.retire_component(vault, step["component_id"])
    return None, {**vaults, main: vault}


def _written(body: bytes) -> tuple:
    """A taken wrap write's classical components ({generation: point}) and rows ((row, SHA-256 of its blob))."""
    value = json.loads(body)
    components = {c["generation"]: base64.b64decode(c["public_key"]) for c in value["components"]
                  if c["kind"] == "classical"}
    return components, [(r, hashlib.sha256(base64.b64decode(r["blob"])).digest()) for r in value["rows"]]


def report_steps(name: str, entry: dict, steps: list, *, other_vaults=(), limit=None) -> dict:
    """A report-step vector: each step is (the step, its expected answer), checked here as it is made. A
    hierarchical vault holds every row retirement needs (``every_row``), so retirement's answer after each step is
    about the reports."""
    entry = entry if entry["mode"] == "direct" else every_row(entry)
    vaults = {e["vault_id"]: proof_vault(e) for e in [entry, *other_vaults]}
    out = []
    for step, expected in steps:
        answer, vaults = run_step(vaults, entry["vault_id"], step, pr.OPEN_FAILURE_REPORTS if limit is None else limit)
        assert answer == expected, (name, step, answer)
        main = vaults[entry["vault_id"]]
        done = dict(step)
        if answer is not None:
            done["answer"] = answer
        done["rows_after"] = [_row_state(r) for r in main.rows.values()]
        done["retirement"] = pr.retirement_decision(main)
        out.append(done)
    vector = {"name": name, "kind": "report-step", "vault": entry}
    if other_vaults:
        vector["other_vaults"] = list(other_vaults)
    if limit is not None:
        vector["limit"] = limit
    vector["steps"] = out
    return vector


def _say(person, statement, *rows, **values) -> dict:
    return {"person_id": person, "statement": statement, "rows": [{"row_id": r} for r in rows], **values}


def _rewrite(row_id: str, label: str, writer: str = PERSON) -> dict:
    return {"change": "rewrite", "row_id": row_id, "writer": writer, "wrap_sha256": _sha_of(label)}


def second_vault() -> dict:
    """A second hierarchical vault the member also holds generation 2 of, with their team private-key row of it."""
    member = backfill_member()
    row = {"row_id": named_uuid("row of the second vault's generation 2 list"), "vault_id": SECOND_VAULT,
           "kind": "teampriv", "epoch": 2, "recipient_id": member, "component": MEMBER_COMPONENT,
           "wrap_sha256": _sha_of("the second vault's team private key of generation 2")}
    entry = proof_vault_entry(rows=[row], classical=CLASSICAL_KEYS)
    entry["vault_id"] = SECOND_VAULT
    return entry


def report_step_vectors() -> list:
    member = backfill_member()
    pending = step_vault(team5={})
    ids = {_label_row(pending, label): label for label in ("list2", "list3", "team5")}
    team5, list2, list3 = (next(i for i, label in ids.items() if label == want) for want in ("team5", "list2", "list3"))
    team7 = named_uuid("row " + TEAM7)
    out = [
        report_steps("a writer's own verification that does not count, a failure report, a new write, a counted "
                     "verification", pending, [
                         (_say(PERSON, "verified", team5), pr.PROOF_ACCEPTED),
                         (_say(member, "failed", team5), pr.PROOF_ACCEPTED),
                         (_rewrite(team5, "the team data-key row of epoch 5, written again after a report"),
                          pr.BACKFILL_STORED),
                         (_say(member, "verified", team5), pr.PROOF_ACCEPTED),
                         (_say(THIRD, "failed", team5), pr.ROW_VERIFIED),
                         (_say(THIRD, "failed", team5), pr.FAILURE_REPORT_OPEN),
                         (_rewrite(team5, "the team data-key row of epoch 5, written over one that counts"),
                          pr.VERIFIED_ROW_KEPT)]),
        report_steps("a verification that counts, recorded after the writer's own", pending, [
            (_say(PERSON, "verified", team5), pr.PROOF_ACCEPTED),
            (_say(member, "verified", team5), pr.PROOF_ACCEPTED),
            (_say(PERSON, "verified", team5), pr.PROOF_ACCEPTED)]),
        report_steps("a verification report of a row with an open failure report", pending, [
            (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED),
            (_say(member, "verified", team5), pr.VERIFY_FAILURE_OPEN),
            (_say(member, "failed", team5), pr.PROOF_ACCEPTED),
            (_say(THIRD, "verified", team5), pr.VERIFY_FAILURE_OPEN),
            (_say(member, "verified", list2, team5), pr.VERIFY_FAILURE_OPEN),
            (_rewrite(team5, "the team data-key row of epoch 5, written again after a report"), pr.BACKFILL_STORED),
            (_say(member, "verified", team5), pr.PROOF_ACCEPTED)]),
        report_steps("a manager's new write of a row with no failure report open, of another recipient",
                     pending, [(_rewrite(team5, "the team data-key row of epoch 5, written again"), pr.ROW_KEPT)]),
    ]
    for label, change in (("is removed from the vault", {"change": "remove", "person_id": THIRD}),
                          ("has their key row of the generation switched off",
                           {"change": "switch-off", "person_id": THIRD, "generation": 2}),
                          ("has their component retired", {"change": "retire-component",
                                                           "component_id": THIRD_COMPONENT})):
        out.append(report_steps(f"a failure report that lapses when its reporter {label}", pending, [
            (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED),
            (change, None),
            (_rewrite(team5, "the team data-key row of epoch 5, written once its report lapsed"), pr.ROW_KEPT),
            (_say(member, "verified", team5), pr.PROOF_ACCEPTED)]))
    out += [
        report_steps("a failure report whose reporter is removed and added again stays lapsed",
                     step_vault(team7={}), [
                         (_say(THIRD, "failed", team7), pr.PROOF_ACCEPTED),
                         ({"change": "remove", "person_id": THIRD}, None),
                         ({"change": "add", "person_id": THIRD, "generations": [PROOF_TEAM_EPOCH],
                           "key_row_id": named_uuid("third holder's key row, added again")}, None),
                         (_say(PERSON, pr.CLOSE_STATEMENT, team7, reporter_id=THIRD), pr.NO_OPEN_REPORT),
                         (_rewrite(team7, "the team data-key row of epoch 7, written once its report lapsed"),
                          pr.ROW_KEPT),
                         (_say(THIRD, "failed", team7), pr.PROOF_ACCEPTED)]),
        report_steps("the limit of failure reports, freed when a report lapses", step_vault(team5={}, team7={}), [
            (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED),
            (_say(THIRD, "failed", team7), pr.FAILURE_REPORT_LIMIT),
            ({"change": "switch-off", "person_id": THIRD, "generation": 2}, None),
            (_say(THIRD, "failed", team7), pr.PROOF_ACCEPTED)], limit=1),
        report_steps("the limit of failure reports counts those recorded with no effect", step_vault(), [
            (_say(THIRD, "failed", team5), pr.ROW_VERIFIED),
            (_say(THIRD, "failed", team7), pr.FAILURE_REPORT_LIMIT)], limit=1),
        report_steps("a manager's close of a failure report on a team data-key row", pending, [
            (_say(member, "failed", team5), pr.PROOF_ACCEPTED),
            (_say(THIRD, pr.CLOSE_STATEMENT, team5, reporter_id=member), pr.NOT_A_MANAGER),
            (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=THIRD), pr.NO_OPEN_REPORT),
            (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=member), pr.PROOF_ACCEPTED),
            (_say(member, "failed", team5), pr.FAILURE_REPORT_CLOSED),
            (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=member), pr.NO_OPEN_REPORT),
            (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED),
            (_rewrite(team5, "the team data-key row of epoch 5, written again after a report"), pr.BACKFILL_STORED),
            (_say(member, "failed", team5), pr.PROOF_ACCEPTED),
            ({**_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=member),
              "rows": [{"row_id": team5, "wrap_sha256": _row_sha(pending, team5)}]}, pr.ROW_CHANGED),
            (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=member), pr.PROOF_ACCEPTED),
            (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=THIRD), pr.NO_OPEN_REPORT),
            (_say(member, "verified", team5), pr.PROOF_ACCEPTED)]),
        report_steps("a close of a failure report whose reporter managed the vault's keys when reporting and no "
                     "longer does", {**pending, "managers": [*pending["managers"], member]}, [
                         (_say(member, "failed", team5), pr.PROOF_ACCEPTED),
                         (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=member), pr.REPORTER_MANAGES),
                         ({"change": "stop-managing", "person_id": member}, None),
                         (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=member), pr.PROOF_ACCEPTED),
                         (_say(member, "failed", team5), pr.FAILURE_REPORT_CLOSED)]),
        report_steps("a close of a lapsed failure report", pending, [
            (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED),
            ({"change": "remove", "person_id": THIRD}, None),
            (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=THIRD), pr.NO_OPEN_REPORT)]),
        report_steps("a close of a failure report on a team private-key row, which its recipient alone decides",
                     step_vault(list2={}), [
                         (_say(member, "failed", list2), pr.PROOF_ACCEPTED),
                         (_say(PERSON, pr.CLOSE_STATEMENT, list2, reporter_id=member), pr.RECIPIENT_DECIDES),
                         ({"change": "remove", "person_id": member}, None)]),
        report_steps("a close by a manager who does not hold the row's generation",
                     step_vault(team5={"failed_by": [member]},
                                holders=[{"person_id": PERSON, "generations": [3]},
                                         {"person_id": member, "generations": [2, 3]}]), [
                         (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=member), pr.NOT_REPORTABLE)]),
        report_steps("a close where the generation's classical component is not its version-2 key",
                     step_vault(team5={"failed_by": [member]}, classical={2: VERIFIER_KEY, 3: VERIFIER_KEY}), [
                         (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=member), pr.CLASSICAL_NOT_CONFIRMED)]),
        report_steps("reports naming a vault and a row of another vault", step_vault(), [
            (_say(member, "failed", second_vault()["rows"][0]["row_id"]), pr.NO_SUCH_ROW),
            (_say(member, "verified", list3, second_vault()["rows"][0]["row_id"]), pr.NO_SUCH_ROW),
            (_say(member, "verified", list3, vault_id=SECOND_VAULT), pr.NO_SUCH_ROW),
            (_say(PERSON, pr.CLOSE_STATEMENT, second_vault()["rows"][0]["row_id"], reporter_id=member),
             pr.NO_SUCH_ROW),
            (_say(member, "failed", second_vault()["rows"][0]["row_id"], vault_id=SECOND_VAULT),
             pr.PROOF_ACCEPTED),
            (_say(member, "verified", list3), pr.PROOF_ACCEPTED)], other_vaults=[second_vault()]),
    ]
    out.append(born_v3_only_steps())
    return out


def _row_sha(entry: dict, row_id: str):
    (row,) = [r for r in entry["rows"] if r["row_id"] == row_id]
    return row["wrap_sha256"]


def born_v3_only_vault(*, row: bool = True) -> dict:
    """The vault of the reports in order once retirement's first transaction made epoch 8, of generation 3, with
    no version-2 team data-key wrap (v3, 16.2): ``retirement_epoch`` and ``v3_only_epoch`` are 8, and generation 3
    still keeps its version-2 value. With ``row``, epoch 8's team data-key row, written by the rotation."""
    entry = step_vault()
    entry["dek_epoch"] = 8
    entry["epoch_generations"].append({"epoch": 8, "generation": 3})
    if row:
        entry["rows"].append(_with_state(_team_row(8, TEAM8), created_by=PERSON))
    entry["retirement_epoch"] = entry["v3_only_epoch"] = 8
    return entry


def lost_epoch(name: str, entry: dict, epoch: int, answer: str) -> dict:
    """Whether the store takes a team data-key row of ``epoch`` (v3, 10.1): ``pr.lost_epoch_decision``."""
    got = pr.lost_epoch_decision(proof_vault(entry), epoch)
    assert got == answer, (name, got)
    return {"name": name, "kind": "lost-epoch", "vault": entry, "epoch": epoch, "answer": answer}


def lost_epoch_vectors() -> list:
    """A team data-key row of an epoch whose version-2 wrap was lost, while its generation keeps its version-2
    value, is refused; one of an epoch born version-3 only is not, nor one once no version-2 value is left."""
    lost = step_vault()
    lost["version_2_team_epochs"] = [e for e in lost["version_2_team_epochs"] if e != 5]
    lost["rows"] = [r for r in lost["rows"] if not (r["kind"] == "team" and r["epoch"] == 5)]
    later = born_v3_only_vault(row=False)
    later["dek_epoch"], later["v3_only_epoch"] = 9, 9
    later["epoch_generations"].append({"epoch": 9, "generation": 3})
    retired = {**lost, "version_2_team_keys": [], "version_2_team_epochs": []}
    current = {**retired, "rows": [r for r in retired["rows"] if not (r["kind"] == "team" and r["epoch"] == 7)]}
    return [
        lost_epoch("a team data-key row of an epoch born version-3 only, while its generation keeps its version-2 "
                   "value", born_v3_only_vault(row=False), 8, pr.BACKFILL_STORED),
        lost_epoch("a team data-key row of an epoch that lost its version-2 wrap, while its generation keeps its "
                   "version-2 value", lost, 5, pr.LOST_EPOCH_ROW),
        lost_epoch("a team data-key row of the epoch retirement made, after a later version-3-only rotation",
                   later, 8, pr.BACKFILL_STORED),
        lost_epoch("a team data-key row of an epoch without its version-2 wrap, once no version-2 value is left",
                   retired, 5, pr.NO_VERSION_2_LEFT),
        lost_epoch("a team data-key row of the current epoch, once no version-2 value is left", current, 7,
                   pr.BACKFILL_STORED),
        lost_epoch("a team data-key row of an epoch that keeps its version-2 wrap", step_vault(team5=None), 5,
                   pr.BACKFILL_STORED),
    ]


# --------------------------------------------------------------------------------------------------------------
# The writes a protected vault lives from (v3, 10.1 and 16.2): a share, a team rotation, the owner's reset and the
# re-grant, version 3 only; and a write of an earlier epoch or generation, refused
# --------------------------------------------------------------------------------------------------------------

SHARED = named_uuid("a holder a share adds once the vault is protected")
SHARED_COMPONENT = named_uuid("the component of the holder a share adds once the vault is protected")
OWNER_NEW_COMPONENT = named_uuid("the owner's new component, before the owner's reset")
MEMBER_NEW_COMPONENT = named_uuid("the member's new component, once the vault is protected")
ROTATED_HYBRID, ROTATED_CLASSICAL = "team generation 4", "team classical generation 4"


def protected_vault(*, components: dict = None) -> dict:
    """The vault of the reports in order once it is protected: retirement's first transaction made epoch 7, born
    version-3 only (``retirement_epoch`` and ``v3_only_epoch`` are 7), and its second set every version-2 value to
    NULL. ``components`` gives a person's components anew ({person: [(component id, status)]}); the rows sealed to a
    component no longer active are gone with it."""
    entry = step_vault()
    entry.update({"version_2_team_keys": [], "version_2_team_epochs": [], "retirement_epoch": 7, "v3_only_epoch": 7})
    for person, given in (components or {}).items():
        entry["person_components"] = [c for c in entry["person_components"] if c["person_id"] != person] + [
            {"component_id": c, "person_id": person, "status": s} for c, s in given]
    active = {c["component_id"] for c in entry["person_components"] if c["status"] == "active"}
    entry["rows"] = [r for r in entry["rows"] if r["kind"] == "team" or r["component"] in active]
    return entry


def _protected_row(kind: str, epoch: int, recipient: str, component, source: str) -> dict:
    label = f"protected {kind} {epoch} {recipient} {component}"
    if kind == "team" and epoch == 7:
        label = TEAM7
    return {"row_id": named_uuid("row " + label), "kind": kind, "epoch": epoch, "recipient_id": recipient,
            "component": component, "blob": backfill_blob(source), "wrap_case": source}


def rotated_components() -> list:
    """Generation 4's two components, which a team rotation or the owner's reset of the protected vault writes: the
    classical one is the new team public key."""
    return [{"generation": 4, "kind": "hybrid",
             "public_key": v3.HybridKey.from_seed(v3.named_hybrid_seed(ROTATED_HYBRID)).public_key},
            {"generation": 4, "kind": "classical",
             "public_key": kp.point(_pem_of_scalar(v3.named_p384_scalar(ROTATED_CLASSICAL)))}]


def team_rotation_change(source: str) -> dict:
    """A team rotation of the protected vault into generation 4 and epoch 8 (``pr.team_rotation_keys``): each holder
    of generation 3 gets a new key row; ``source`` is ``lineage`` (a proven rotation) or ``owner_reset``."""
    holders = [h["person_id"] for h in step_vault()["holders"] if 3 in h["generations"]]
    return {"change": "team-rotation", "source": source,
            "team_classical_scalar": io.hexval(v3.named_p384_scalar(ROTATED_CLASSICAL)),
            "key_rows": [{"person_id": p, "key_row_id": named_uuid(f"key row of {p} at generation 4")}
                         for p in sorted(holders)]}


def protected_change(vault, change: dict):
    """The vault after the change a write comes with, by the reference's own functions."""
    if change["change"] == "add":
        return pr.add_member(vault, change["person_id"], {g: change["key_row_id"] for g in change["generations"]})
    assert change["change"] == "team-rotation"
    pem = _pem_of_scalar(io.hexjoin(change["team_classical_scalar"]))
    return pr.team_rotation_keys(vault, pem, {k["person_id"]: k["key_row_id"] for k in change["key_rows"]})


def protected_write(name: str, vault: dict, rows: list, answer: str, *, change: dict = None,
                    components: list = ()) -> dict:
    """A wrap write by the vault's manager once the vault is protected, after ``change`` (a share's key row, or a team
    rotation's): ``pr.write_decision`` against the vault the change leaves. Each row's wrap is named by its case in
    hybrid-wrap-v3/; only its header is read."""
    body = pr.wrap_write_body(VAULT, rows, components)
    after = proof_vault(vault)
    if change is not None:
        after = protected_change(after, change)
    got = pr.write_decision(after, PERSON, body)
    assert got == answer, (name, got)
    return {"name": name, "kind": "protected-write", "vault": vault, **({"change": change} if change else {}),
            "writer": PERSON, "body": io.hexval(body), "writes_cases": [r["wrap_case"] for r in rows],
            "answer": answer}


def _rotation_rows(components: dict) -> list:
    """The rows a team rotation into generation 4 writes: a ``0x0223`` of it to each holder of generation 3, sealed
    to their active component (``components``), and the ``0x0213`` of epoch 8."""
    return [*(_protected_row("teampriv", 4, p, c, BACKFILL_LIST) for p, c in sorted(components.items())),
            _protected_row("team", 8, VAULT, 4, BACKFILL_TEAM)]


def protected_writes() -> list:
    """After protection the current and newer epochs stay writable, version 3 only: a share's row to a new holder of
    the current generation, a team rotation's and an owner's reset's new generation with its components and rows,
    and the re-grant of earlier generations to a member's new component. A write of an earlier epoch's team data-key
    row, or of an earlier generation's components, is refused (``no-version-2-form-left``), and an epoch that was
    current is an earlier one once a team rotation has made the next."""
    member = backfill_member()
    holders = {PERSON: COMPONENT, THIRD: THIRD_COMPONENT, member: MEMBER_COMPONENT}
    shared = protected_vault(components={SHARED: [(SHARED_COMPONENT, "active")]})
    reset = protected_vault(components={PERSON: [(COMPONENT, "retired"), (OWNER_NEW_COMPONENT, "active")]})
    moved = protected_vault(components={member: [(MEMBER_COMPONENT, "retired"), (MEMBER_NEW_COMPONENT, "active")]})
    without_2 = protected_vault()
    without_2["rows"] = [r for r in without_2["rows"] if r["epoch"] not in (2, 5)]
    without_2["team_components"] = [{"generation": 3, "status": "active"}]
    without_2["classical_components"] = [c for c in without_2["classical_components"] if c["generation"] == 3]
    without_2["component_writers"] = [w for w in without_2["component_writers"] if w["generation"] == 3]
    without_5 = protected_vault()
    without_5["rows"] = [r for r in without_5["rows"] if not (r["kind"] == "team" and r["epoch"] == 5)]
    return [
        protected_write("a share once the vault is protected: the new holder's team private-key row of the current "
                        "generation", shared, [_protected_row("teampriv", 3, SHARED, SHARED_COMPONENT, BACKFILL_LIST)],
                        pr.PROOF_ACCEPTED, change={"change": "add", "person_id": SHARED, "generations": [3],
                                                   "key_row_id": named_uuid("key row of the shared holder at 3")}),
        protected_write("a team rotation once the vault is protected: generation 4's components and rows",
                        protected_vault(), _rotation_rows(holders), pr.PROOF_ACCEPTED,
                        change=team_rotation_change("lineage"), components=rotated_components()),
        protected_write("the owner's reset once the vault is protected: generation 4's components and rows, the "
                        "owner's to their new component", reset,
                        _rotation_rows({**holders, PERSON: OWNER_NEW_COMPONENT}), pr.PROOF_ACCEPTED,
                        change=team_rotation_change("owner_reset"), components=rotated_components()),
        protected_write("the re-grant once the vault is protected: a member's team private-key rows of both "
                        "generations, to their new component", moved,
                        [_protected_row("teampriv", g, member, MEMBER_NEW_COMPONENT, BACKFILL_LIST) for g in (2, 3)],
                        pr.PROOF_ACCEPTED),
        protected_write("an earlier generation's components once the vault is protected", without_2,
                        [_protected_row("teampriv", 2, member, MEMBER_COMPONENT, BACKFILL_LIST)],
                        pr.NO_VERSION_2_LEFT, components=team_components(2, "team generation 2", CLASSICAL_KEYS[2])),
        protected_write("an earlier epoch's team data-key row once the vault is protected", without_5,
                        [_protected_row("team", 5, VAULT, 2, BACKFILL_TEAM)], pr.NO_VERSION_2_LEFT),
        protected_write("after a team rotation of the protected vault, a team data-key row of the epoch before it",
                        protected_vault(), [_protected_row("team", 7, VAULT, 3, BACKFILL_TEAM)], pr.NO_VERSION_2_LEFT,
                        change=team_rotation_change("lineage")),
    ]


KEPT_CASE = "a component retired once the vault is protected: the rows sealed to it, each the last form of its " \
            "generation, are kept"
KEPT_TOO_CASE = "a component retired once the vault is protected: a row another holder's row of its generation " \
                "also opens is kept too, as is the row of the other generation"
KEPT_OPENED_CASE = "a component retired once the vault is protected, its rows kept: the re-grant to the new " \
                   "component and a failure report on it leave them, and the member's verification of the new row " \
                   "of generation 3 takes that generation's kept row alone"
DIRECT_KEPT_CASE = "a direct vault: a component retired once the vault is protected, its rows kept though the " \
                   "manager holds rows of both epochs, the re-grant, and the verification of epoch 3's new row"
REPLACED_KEPT_CASE = "a component retired while the vault moves, epoch 5 having lost its version-2 wrap and its " \
                     "team data-key row: generation 2's row is kept, and a write replacing generation 2's " \
                     "components, which names no kept row, takes it with it"
KEPT_WHILE_RETIRING_CASE = "a component retired while the vault retires: the row of generation 3, whose epoch 8 " \
                           "was born version-3 only, is kept, and generation 2's, which version 2 still opens, is " \
                           "deleted"


def _third_holds_generation_3() -> dict:
    """The protected vault with the third holder's own row of generation 3, written by the back-fill's writer."""
    third = protected_vault()
    third["rows"].append(_with_state(stored_row_entry("generation 3 list of the third holder", "teampriv", 3,
                                                      MEMBER_COMPONENT, LIST_V3), created_by=PERSON))
    third["rows"][-1]["recipient_id"], third["rows"][-1]["component"] = THIRD, THIRD_COMPONENT
    return third


def _write_step(rows: list, components: list = ()) -> dict:
    return {"change": "write", "writer": PERSON, "body": io.hexval(pr.wrap_write_body(VAULT, rows, components))}


def kept_row_steps() -> list:
    """The kept row of a key given up (v3, 3.3): once the vault is protected, the member's component is retired.
    Each of their team private-key rows stays, kept, whoever else holds a row of its generation: it is served to
    nobody, so a verification of it is not taken, even from its own recipient with a new component; a retirement of
    old epochs below epoch 7 takes the kept row of generation 2 with its epoch 5 and leaves generation 3's. Where
    the third holder has a served row of generation 3 too, the member's row of it is kept all the same. The re-grant
    to the new component leaves the kept rows, and so do the third holder's verification of their own row and the
    member's failure report on a new row; the member's verification of their new row of generation 3 takes the
    kept row of generation 3 and leaves generation 2's."""
    member = backfill_member()
    list2, list3 = (named_uuid("row " + label) for label in ("generation 2 list", "generation 3 list"))
    retire = {"change": "retire-component", "component_id": MEMBER_COMPONENT}
    new = {"change": "new-component", "person_id": member, "component_id": MEMBER_NEW_COMPONENT}
    regrant = [_protected_row("teampriv", g, member, MEMBER_NEW_COMPONENT, BACKFILL_LIST) for g in (2, 3)]
    third_row = named_uuid("row generation 3 list of the third holder")
    return [
        report_steps(KEPT_CASE, protected_vault(), [
            (retire, None), (new, None),
            (_say(member, "verified", list3), pr.NOT_REPORTABLE),
            ({"change": "retire-old-epochs", "lowest_in_use": 7}, None)]),
        report_steps(KEPT_TOO_CASE, _third_holds_generation_3(), [(retire, None)]),
        report_steps(KEPT_OPENED_CASE, _third_holds_generation_3(), [
            (retire, None), (new, None),
            (_write_step(regrant), pr.PROOF_ACCEPTED),
            (_say(THIRD, "verified", third_row), pr.PROOF_ACCEPTED),
            (_say(member, "failed", regrant[0]["row_id"]), pr.FAILURE_RECORDED),
            (_say(member, "verified", regrant[1]["row_id"]), pr.PROOF_ACCEPTED)]),
        direct_kept_steps(),
        replaced_kept_steps(),
        kept_while_retiring_steps(),
    ]


def _own_direct_row(person: str, component: str, epoch: int, label: str) -> dict:
    return _with_state({"row_id": named_uuid("row " + label), "vault_id": DIRECT_VAULT, "kind": "direct",
                        "epoch": epoch, "recipient_id": person, "component": component, "wrap_sha256": _sha_of(label)},
                       created_by=PERSON, verified_by=person)


def direct_kept_steps() -> dict:
    """A protected direct vault in which the manager and the pending person each hold a verified row of epochs 3
    and 4. The pending person gives up their key: both their rows are kept, though the manager's rows of the same
    epochs are served. With a new component, the manager's re-grant of both epochs to it leaves the kept rows; the
    pending person's verification of the new row of epoch 3 takes the kept row of epoch 3 and leaves epoch 4's."""
    rows = [_own_direct_row(PERSON, COMPONENT, e, f"the manager's own direct row of epoch {e}") for e in (3, 4)] + \
        [_own_direct_row(PENDING_PERSON, PENDING_RETIRED, e, f"the pending person's earlier row of epoch {e}")
         for e in (3, 4)]
    entry = after_grant(components=[(COMPONENT, PERSON, "active"), (GRANTEE_COMPONENT, GRANTEE, "active"),
                                    (PENDING_RETIRED, PENDING_PERSON, "active")], rows=rows)
    regrant = [_direct_row(w, PENDING_NEW) for w in regrant_wraps()]
    return report_steps(DIRECT_KEPT_CASE, entry, [
        ({"change": "retire-component", "component_id": PENDING_RETIRED}, None),
        ({"change": "new-component", "person_id": PENDING_PERSON, "component_id": PENDING_NEW}, None),
        ({"change": "write", "writer": PERSON, "body": io.hexval(pr.wrap_write_body(DIRECT_VAULT, regrant))},
         pr.PROOF_ACCEPTED),
        (_say(PENDING_PERSON, "verified", regrant[0]["row_id"], vault_id=DIRECT_VAULT), pr.PROOF_ACCEPTED)])


def replaced_kept_steps() -> dict:
    """The vault of a replacement while it moves (``replacing_vault``), but epoch 5 lost its version-2 team data-key
    wrap and has no team data-key row, and the back-fill's writer has a component: the member gives up their key,
    and their team private-key row of generation 2 is kept, since generation 2 has an epoch that keeps no version-2
    form. The seed of generation 2 then reaches nobody, and the writer's write of generation 2's components with
    their own row of it, which names no kept row, is taken and takes the kept row with it."""
    entry = replacing_vault(version_2_team_epochs=[7])
    entry["person_components"] = [*entry["person_components"],
                                  {"component_id": COMPONENT, "person_id": PERSON, "status": "active"}]
    entry["rows"] = [r for r in entry["rows"] if not (r["kind"] == "team" and r["epoch"] == 5)]
    own = _protected_row("teampriv", 2, PERSON, COMPONENT, BACKFILL_LIST)
    return report_steps(REPLACED_KEPT_CASE, entry, [
        ({"change": "retire-component", "component_id": MEMBER_COMPONENT}, None),
        (_write_step([own], team_components(2, "team generation 2", CLASSICAL_KEYS[2])), pr.PROOF_ACCEPTED)])


def kept_while_retiring_steps() -> dict:
    """The vault once retirement's first transaction made epoch 8 of generation 3, with no version-2 team data-key
    wrap (``born_v3_only_vault``): generation 3 keeps its version-2 team private key, but epoch 8 opens only through
    the hybrid seed. The member gives up their key: their row of generation 3 is kept, and their row of generation
    2, whose every epoch still opens through version 2, is deleted."""
    return report_steps(KEPT_WHILE_RETIRING_CASE, born_v3_only_vault(), [
        ({"change": "retire-component", "component_id": MEMBER_COMPONENT}, None)])


LOST_OPENED_BY_NOBODY_CASE = "a protected vault: the member gives up their key; the back-fill's writer manages " \
                             "the vault and holds both generations, but has opened neither"


def _team_own_row(person: str, component: str, generation: int, label: str, **state) -> dict:
    """A person's own team private-key row of ``generation``, written by the back-fill's writer."""
    return _with_state({"row_id": named_uuid("row " + label), "vault_id": VAULT, "kind": "teampriv",
                        "epoch": generation, "recipient_id": person, "component": component,
                        "wrap_sha256": _sha_of(label)}, created_by=PERSON, **state)


def _opened(entry: dict, person: str, component: str, generations, *, verified: bool = True) -> dict:
    """The vault with ``person``'s own rows of ``generations``, verified by them when ``verified``."""
    rows = [_team_own_row(person, component, g, f"own generation {g} row of {NAMES_OF.get(person, person)}",
                          **({"verified_by": person} if verified else {})) for g in generations]
    return {**entry, "rows": [*entry["rows"], *rows]}


def loss_list(name: str, vaults: list, person: str, lost: dict) -> dict:
    """A loss-list vector: what ``person`` would lose by giving up their key in use (``pr.lost_vaults``), each vault
    with its epochs (direct) or generations (hierarchical), in the one form the body's ``lost_vaults`` carries,
    checked here as it is made against ``pr.lost_in_vault``."""
    readers = {e["vault_id"]: proof_vault(e) for e in vaults}
    got = {v: pr.lost_in_vault(vault, person) for v, vault in readers.items()}
    assert {v: n for v, n in got.items() if n} == lost, (name, got)
    lost_vaults = [{"vault_id": v, pr.lost_kind(readers[v]): n} for v, n in sorted(lost.items())]
    assert pr.lost_vaults(readers, person) == lost_vaults and pr.lost_vaults_form(lost_vaults), name
    return {"name": name, "kind": "loss-list", "vaults": vaults, "person_id": person, "lost_vaults": lost_vaults}


def _direct_protected(*, opened: bool) -> dict:
    """The protected direct vault of ``direct_kept_steps``, before the pending person gives up their key, with the
    manager's own rows of epochs 1 to 4, which the manager verified when ``opened``."""
    rows = [_own_direct_row(PERSON, COMPONENT, e, f"the manager's own direct row of epoch {e}") for e in (1, 2, 3, 4)]
    if not opened:
        rows = [{k: v for k, v in r.items() if k != "verified_by"} for r in rows]
    rows += [_own_direct_row(PENDING_PERSON, PENDING_RETIRED, e, f"the pending person's earlier row of epoch {e}")
             for e in (3, 4)]
    return after_grant(components=[(COMPONENT, PERSON, "active"), (GRANTEE_COMPONENT, GRANTEE, "active"),
                                   (PENDING_RETIRED, PENDING_PERSON, "active")], rows=rows)


def loss_lists() -> list:
    """Which vaults a person would lose by giving up their key in use (envelope design, section 10, step 3): each
    epoch or generation they hold that no version-2 form opens and that no other holder who may manage the vault
    has opened (verified a row of it sealed to their key in use). The back-fill's writer's key rows alone do not
    count, nor do rows of theirs nobody has verified, nor the third holder's opened rows (they do not manage the
    vault); a version-2 form left does; and in a vault that retires, a generation that keeps its version-2 team
    private key but has an epoch without a version-2 team data-key wrap is lost all the same."""
    member = backfill_member()
    protected = protected_vault()
    retiring = step_vault()
    retiring.update({"version_2_team_epochs": [5], "retirement_epoch": 7, "v3_only_epoch": 7})
    return [
        loss_list(LOST_OPENED_BY_NOBODY_CASE, [protected], member, {VAULT: [2, 3]}),
        loss_list("a protected vault: the member gives up their key; the back-fill's writer has rows of both "
                  "generations nobody has verified", [_opened(protected, PERSON, COMPONENT, (2, 3), verified=False)],
                  member, {VAULT: [2, 3]}),
        loss_list("a protected vault: the member gives up their key; the back-fill's writer has opened both "
                  "generations", [_opened(protected, PERSON, COMPONENT, (2, 3))], member, {}),
        loss_list("a protected vault: the member gives up their key; the back-fill's writer has opened generation 3 "
                  "alone", [_opened(protected, PERSON, COMPONENT, (3,))], member, {VAULT: [2]}),
        loss_list("a protected vault: the member gives up their key; the third holder, who does not manage the "
                  "vault, has opened both generations", [_opened(protected, THIRD, THIRD_COMPONENT, (2, 3))], member,
                  {VAULT: [2, 3]}),
        loss_list("a vault that moves: the member gives up their key; every generation keeps its version-2 forms",
                  [step_vault()], member, {}),
        loss_list("a vault that retires: generation 3 keeps its version-2 team private key, but its epoch 7 was born "
                  "version-3 only", [retiring], member, {VAULT: [3]}),
        loss_list("a protected direct vault: the pending person gives up their key; the manager has opened epochs 3 "
                  "and 4", [_direct_protected(opened=True), protected], PENDING_PERSON, {}),
        loss_list("a protected direct vault: the pending person gives up their key; the manager's rows of epochs 3 "
                  "and 4 are not verified", [_direct_protected(opened=False), protected], PENDING_PERSON,
                  {DIRECT_VAULT: [3, 4]}),
        loss_list(LOST_IN_PART_CASE, [_direct_in_part(), protected], PENDING_PERSON, {DIRECT_VAULT: [3, 4]}),
        loss_list(TWO_VAULTS_LOST_CASE, [protected, _second_protected(protected)], member,
                  {VAULT: [2, 3], SECOND_LOST_VAULT: [2, 3]}),
    ]


TWO_VAULTS_LOST_CASE = ("two protected vaults: the member gives up their key and loses both generations of each; the "
                        "vaults are given out of the order of their ids, and are named in it")
SECOND_LOST_VAULT = named_uuid("a second vault the member holds")


def _second_protected(protected: dict) -> dict:
    """A copy of the protected vault under another id, one that sorts before the first vault's: the loss names the
    two vaults in the order of their ids, whatever order the server reads them in."""
    assert SECOND_LOST_VAULT < protected["vault_id"]
    return json.loads(json.dumps(protected).replace(protected["vault_id"], SECOND_LOST_VAULT))


LOST_IN_PART_CASE = ("a direct vault: the pending person gives up their key; they also hold epoch 2, which keeps its "
                     "version-2 form, so the vault is lost in part, with the same epochs")


def _direct_in_part() -> dict:
    """The direct vault of the vector before it, where the pending person also holds epoch 2 and epoch 2 keeps its
    version-2 data key: they lose epochs 3 and 4 and keep epoch 2, so the vault is lost in part, not in whole. The
    epochs lost are the same, and so is the body: whether a vault is lost in whole is named, never bound."""
    entry = _direct_protected(opened=False)
    members = [{**m, "epochs": [2, *m["epochs"]]} if m["person_id"] == PENDING_PERSON else m for m in entry["members"]]
    return {**entry, "members": members, "version_2_epochs": [2]}


def leaving(name: str, entry: dict, person: str, unopened: list) -> dict:
    """A leaving vector: what nobody who stays has opened once ``person`` leaves (``pr.unopened_after_leaving``)."""
    got = pr.unopened_after_leaving(proof_vault(entry), person)
    assert got == unopened, (name, got)
    return {"name": name, "kind": "leaving", "vault": entry, "person_id": person, "unopened": unopened}


def leavings() -> list:
    """A removal, a switching off or a deletion of an account asks for a confirmation where it leaves an epoch or
    generation that nobody who stays has opened (v3, 16.1): any holder who stays counts, a manager or not, through a
    row of their own they verified; nobody's key row alone does."""
    member = backfill_member()
    protected = protected_vault()
    return [
        leaving("a protected vault: the member, who alone opened both generations, leaves", protected, member, [2, 3]),
        leaving("a protected vault: the member leaves; the third holder has opened both generations",
                _opened(protected, THIRD, THIRD_COMPONENT, (2, 3)), member, []),
        leaving("a protected vault: the member leaves; the back-fill's writer has rows of both generations nobody "
                "has verified", _opened(protected, PERSON, COMPONENT, (2, 3), verified=False), member, [2, 3]),
        leaving("a protected direct vault: the pending person leaves; the manager has opened every epoch",
                _direct_protected(opened=True), PENDING_PERSON, []),
        leaving("a protected direct vault: the manager leaves; the pending person has opened epochs 3 and 4, and "
                "nobody else holds epochs 1 and 2",
                _direct_protected(opened=True), PERSON, [1, 2]),
    ]


def demotion(name: str, entry: dict, person: str, unopened: list) -> dict:
    """A demotion vector: what nobody who stays and may manage the vault's keys has opened once ``person`` no longer
    may (``pr.unopened_after_demotion``)."""
    got = pr.unopened_after_demotion(proof_vault(entry), person)
    assert got == unopened, (name, got)
    return {"name": name, "kind": "demotion", "vault": entry, "person_id": person, "unopened": unopened}


def demotions() -> list:
    """A demotion asks for a confirmation where it leaves an epoch or generation that nobody who stays and may manage
    the vault's keys has opened (v3, 16.1): the demoted person still opens it, but nobody who stays may re-grant it."""
    protected = protected_vault()
    member = backfill_member()
    return [
        demotion("a protected vault: the back-fill's writer, the one manager, is demoted; only the member opened "
                 "both generations", protected, PERSON, [2, 3]),
        demotion("a protected vault: the member is demoted; the back-fill's writer, who manages the vault, opened "
                 "both generations", _opened(protected, PERSON, COMPONENT, (2, 3)), member, []),
        demotion("a protected vault: the back-fill's writer, the one manager, who opened both generations, is "
                 "demoted", _opened(protected, PERSON, COMPONENT, (2, 3)), PERSON, [2, 3]),
    ]


def passing(name: str, entry: dict, passed: list) -> dict:
    """A rotation's vector: the holders it passes over (``pr.passed_over``), whom nothing of it is sealed to."""
    got = pr.passed_over(proof_vault(entry))
    assert got == passed, (name, got)
    return {"name": name, "kind": "passed-over", "vault": entry, "passed_over": passed}


def passings() -> list:
    """Whom a rotation passes over (v3, 10.1, "Rotations and holders without a key in use"): each holder of the
    current epoch or generation with no key in use, a waiting one or none, whom the answer names."""
    member = backfill_member()
    given_up = _direct_protected(opened=True)
    given_up["person_components"] = [{**c, "status": "retired"} if c["component_id"] == PENDING_RETIRED else c
                                     for c in given_up["person_components"]]
    return [
        passing("a protected vault: every holder of the current generation has a key in use", protected_vault(), []),
        passing("a protected vault: the member gave up their key, and their new one waits",
                protected_vault(components={member: [(MEMBER_COMPONENT, "retired"),
                                                     (MEMBER_NEW_COMPONENT, "pending-pop")]}), [member]),
        passing("a protected direct vault: every holder of the current epoch has a key in use",
                _direct_protected(opened=True), []),
        passing("a protected direct vault: the pending person gave up their key and has none", given_up,
                [PENDING_PERSON]),
    ]


def born_v3_only_steps() -> dict:
    """An epoch born version-3 only (v3, 16.2): epoch 8, of generation 3, has no version-2 team data-key wrap, so
    its team data-key row needs no verification and a failure report on it is recorded with no effect, though its
    generation keeps version-2 team private-key rows."""
    member = backfill_member()
    entry = born_v3_only_vault()
    team8 = named_uuid("row " + TEAM8)
    return report_steps("a failure report of a team data-key row of an epoch born version-3 only", entry, [
        (_say(member, "failed", team8), pr.FAILURE_RECORDED),
        (_say(member, "failed", team8), pr.FAILURE_REPORT_OPEN),
        (_say(THIRD, "verified", team8), pr.PROOF_ACCEPTED)])


def replacement(name: str, entry: dict, label_or_id: str, writer: str, answer: str, *,
                replaces_components: bool = False) -> dict:
    row_id = _label_row(entry, label_or_id) if label_or_id in ("list2", "list3", "team5", "own2") else label_or_id
    vault = proof_vault(entry)
    got = pr.replacement_decision(vault, vault.rows[row_id], writer, replaces_components=replaces_components)
    assert got == answer, (name, got)
    return {"name": name, "kind": "replacement", "vault": entry, "row_id": row_id, "writer": writer,
            "replaces_components": replaces_components, "answer": answer}


def _direct_replacement_vault(*, version_2=(3,), **state) -> dict:
    """The direct vault after the grants, with the grantee's rows of epochs 3 and 4 and the epochs that keep a
    version-2 form given."""
    earlier = _with_state(_direct_stored_row(grant_wrap(), GRANTEE_COMPONENT), created_by=PERSON,
                          **state.get("earlier", {}))
    current = {k: v for k, v in _direct_stored_row(grant_wrap(), GRANTEE_COMPONENT).items() if k != "wrap_case"}
    current.update({"row_id": named_uuid("the grantee's epoch 4 row"), "epoch": DIRECT_EPOCH,
                    "wrap_sha256": _sha_of("the direct vault's epoch 4 for the grantee")})
    entry = after_grant(rows=[earlier, _with_state(current, created_by=PERSON, **state.get("current", {}))])
    entry["version_2_epochs"] = list(version_2)
    if version_2:
        entry["retirement_epoch"] = entry["v3_only_epoch"] = None
    return entry


def _switched_off(entry: dict, person: str, epoch: int) -> dict:
    """A direct vault entry with ``person``'s key row of ``epoch`` switched off: they no longer hold it."""
    members = [{**m, "epochs": [e for e in m["epochs"] if e != epoch]} if m["person_id"] == person else m
               for m in entry["members"]]
    return {**entry, "members": members}


def replacement_vectors() -> list:
    member = backfill_member()
    earlier = _direct_stored_row(grant_wrap(), GRANTEE_COMPONENT)["row_id"]
    current = named_uuid("the grantee's epoch 4 row")
    protected = {"classical": CLASSICAL_KEYS, "team5": {"failed_by": [THIRD]}}
    no_version_2 = step_vault(**protected)
    no_version_2["version_2_team_keys"], no_version_2["version_2_team_epochs"] = [], []
    return [
        replacement("a manager's write over a team data-key row that counts", step_vault(), "team5", PERSON,
                    pr.VERIFIED_ROW_KEPT),
        replacement("a manager's write over a team data-key row with no failure report open", step_vault(team5={}),
                    "team5", PERSON, pr.ROW_KEPT),
        replacement("a manager's write over a team data-key row with a holder's failure report open",
                    step_vault(team5={"failed_by": [THIRD]}), "team5", PERSON, pr.BACKFILL_STORED),
        replacement("a write over a team data-key row its writer verified, not counted, with a holder's failure "
                    "report open", step_vault(team5={"verified_by": PERSON, "failed_by": [THIRD]}),
                    "team5", PERSON, pr.BACKFILL_STORED),
        replacement("a manager's write over a team data-key row whose only failure report lapsed",
                    step_vault(team5={"failed_by": [GONE_PERSON]}), "team5", PERSON, pr.ROW_KEPT),
        replacement("a manager's write over a team data-key row whose failure report was recorded with no effect",
                    step_vault(team5={"recorded_by": [THIRD]}), "team5", PERSON, pr.ROW_KEPT),
        replacement("a manager's write over a team data-key row whose failure report was closed",
                    step_vault(team5={"closed": [{"person_id": THIRD,
                                                  "wrap_sha256": _row_sha(step_vault(), _label_row(step_vault(),
                                                                                                   "team5"))}]}),
                    "team5", PERSON, pr.ROW_KEPT),
        replacement("a manager's write over a team data-key row with a failure report open, once no version-2 form "
                    "is left", no_version_2, "team5", PERSON, pr.ROW_KEPT),
        replacement("a member's write over their own team private-key row", step_vault(own2={}), "own2", PERSON,
                    pr.BACKFILL_STORED),
        replacement("a write over another member's team private-key row of a generation whose components it "
                    "replaces", step_vault(list2={}), "list2", PERSON, pr.BACKFILL_STORED,
                    replaces_components=True),
        replacement("a write over another member's team private-key row of a generation whose components it "
                    "keeps", step_vault(list2={}), "list2", PERSON, pr.ROW_KEPT),
        replacement("a manager's write over another member's direct row of an earlier epoch, while it keeps a "
                    "version-2 form", _direct_replacement_vault(), earlier, PERSON, pr.ROW_KEPT),
        replacement("a write over another member's direct row with their failure report open, while it keeps "
                    "version 2", _direct_replacement_vault(earlier={"failed_by": [GRANTEE]}), earlier,
                    PERSON, pr.BACKFILL_STORED),
        replacement("a manager's write over another member's direct row with their failure report open, after "
                    "protection", _direct_replacement_vault(version_2=(), earlier={"failed_by": [GRANTEE]}), earlier,
                    PERSON, pr.BACKFILL_STORED),
        replacement("a manager's write over another member's direct row with their failure report recorded, after "
                    "protection", _direct_replacement_vault(version_2=(), earlier={"recorded_by": [GRANTEE]}),
                    earlier, PERSON, pr.BACKFILL_STORED),
        replacement("a manager's write over another member's once-verified direct row with their failure report "
                    "open, after protection", _direct_replacement_vault(
                        version_2=(), earlier={"failed_by": [GRANTEE], "verified_by": GRANTEE}), earlier,
                    PERSON, pr.ROW_KEPT),
        replacement("a manager's write over another member's direct row with another person's failure report open, "
                    "after protection", _direct_replacement_vault(version_2=(), earlier={"failed_by": [PERSON]}),
                    earlier, PERSON, pr.ROW_KEPT),
        replacement("a manager's write over another member's direct row whose failure report lapsed when their key "
                    "row of the epoch was switched off, after protection",
                    _switched_off(_direct_replacement_vault(version_2=(), earlier={"failed_by": [GRANTEE]}),
                                  GRANTEE, 3),
                    earlier, PERSON, pr.ROW_KEPT),
        replacement("a manager's write over another member's direct row of the current epoch, after protection",
                    _direct_replacement_vault(version_2=()), current, PERSON, pr.ROW_KEPT),
        replacement("a manager's write over a direct row its recipient verified",
                    _direct_replacement_vault(earlier={"verified_by": GRANTEE}), earlier, PERSON,
                    pr.VERIFIED_ROW_KEPT),
        replacement("a member's write over their own direct row", _direct_replacement_vault(), earlier, GRANTEE,
                    pr.BACKFILL_STORED),
    ] + [replacement("a member's write over a team data-key row, which is never their own", step_vault(team5={}),
                     "team5", member, pr.ROW_KEPT)]


def components_retirement() -> list:
    """16.1: every generation that keeps its version-2 value and has an active holder has its components."""
    member = backfill_member()
    entry = counted_vault(team5=None, list2=None)
    entry["team_components"] = [c for c in entry["team_components"] if c["generation"] != 2]
    entry["classical_components"] = [c for c in entry["classical_components"] if c["generation"] != 2]
    unheld = {**entry, "holders": [{"person_id": PERSON, "generations": [3]}, {"person_id": member,
                                                                               "generations": [3]}]}
    return [retirement("a vault whose generation 2 keeps its version-2 value and has a holder, but no components",
                       pr.COMPONENTS_NOT_CONFIRMED, entry),
            retirement("the same vault once no one holds generation 2", pr.RETIREMENT_ALLOWED, every_row(unheld))]


def amendment_cases() -> list:
    """A manager's close, under the identity proof of a report, and a generation back-fill that replaces another
    manager's components of a generation no row of which counts yet."""
    member = backfill_member()
    vault = proof_vault_entry(classical=CLASSICAL_KEYS)
    vault["person_components"].append({"component_id": COMPONENT, "person_id": PERSON, "status": "active"})
    vault["rows"] = [_with_state(r, failed_by=[member]) if r["kind"] == "team" else r for r in vault["rows"]]
    team = [r for r in vault["rows"] if r["kind"] == "team"]
    replacing = replacing_vault()
    body, sources = backfill_write()
    return [statement_case(CLOSE_CASE, pr.CLOSE_STATEMENT, PERSON, vault=vault, vault_id=VAULT, reporter_id=member,
                           rows=_report_rows([team[0]["row_id"]], vault["rows"])),
            wrap_write_case(REPLACING_WRITE_CASE, "back-fill", body, sources, replacing)]


def replacing_vault(**changes) -> dict:
    """Generation 2's components were written by another manager, and its rows stored, none of them counting yet."""
    entry = proof_vault_entry(classical=CLASSICAL_KEYS)
    entry["rows"] = [r for r in entry["rows"] if r["epoch"] != 3 or r["kind"] != "teampriv"]
    entry["component_writers"] = [{"generation": 2, "person_id": OTHER_PERSON}]
    entry.update(changes)
    return entry


COMPONENTS_FIRST_CASE = "a wrap write: a team private-key row in the same write as its generation's components"


def components_first_cases() -> list:
    """A team private-key row of generation 2, which has no components yet, taken in the same write as them."""
    components = team_components(2, "team generation 2", CLASSICAL_KEYS[2])
    body = pr.wrap_write_body(VAULT, backfill_rows()[:1], components)
    return [wrap_write_case(COMPONENTS_FIRST_CASE, "back-fill", body, [BACKFILL_LIST],
                            proof_vault_entry(team_components=(3,), rows=[], classical={3: VERIFIER_KEY}))]


def components_first_vectors(by_name: dict) -> list:
    """The same team private-key row without the components, refused by the wrap write and by the store rule, also
    once the generation's hybrid component is retired: no team private-key row of a generation is stored before its
    components are."""
    first = by_name[COMPONENTS_FIRST_CASE]
    name = "a team private-key row of a generation that has no components, without them"
    body = pr.wrap_write_body(VAULT, backfill_rows()[:1])
    challenge, header = _signed_write(name, first, body)
    retired = [{"generation": 2, "status": "retired"}, {"generation": 3, "status": "active"}]
    return [
        proof_refusal(name, first, pr.NO_ACTIVE_COMPONENTS, challenge=challenge, body=body, header=header),
        backfill_store("a back-filled team private-key wrap at generation 2, which has no components",
                       BACKFILL_LIST, _write("teampriv"), pr.NO_ACTIVE_COMPONENTS,
                       backfill_vault(team_components=[{"generation": 3, "status": "active"}])),
        backfill_store("a back-filled team private-key wrap at generation 2, whose hybrid component is retired",
                       BACKFILL_LIST, _write("teampriv"), pr.NO_ACTIVE_COMPONENTS,
                       backfill_vault(team_components=retired)),
    ]


def v3_only_mark_vectors() -> list:
    """The lower of the two columns that is set decides an epoch born version-3 only: with ``retirement_epoch``
    unset, ``v3_only_epoch`` alone does."""
    entry = born_v3_only_vault(row=False)
    del entry["retirement_epoch"]
    return [lost_epoch("a team data-key row of an epoch at v3_only_epoch, with retirement_epoch unset, while its "
                       "generation keeps its version-2 value", entry, 8, pr.BACKFILL_STORED)]


def amendment_refusals(by_name: dict) -> list:
    close, failed, team = by_name[CLOSE_CASE], by_name[FAILURE_CASE], by_name[TEAM_REPORT_CASE]
    replacing, regrant, kit = by_name[REPLACING_WRITE_CASE], by_name[REGRANT_WRITE_CASE], by_name[KIT_CASE]
    member = backfill_member()
    out = []
    value = json.loads(io.hexjoin(close["body"]))
    name = "a close by a holder who does not manage the vault"
    account = account_entry(member)
    challenge, header = _signed_statement(name, close, io.hexjoin(close["body"]), account=account)
    out.append(proof_refusal(name, close, pr.NOT_A_MANAGER, challenge=challenge, account=account, header=header))
    name = "a close of a failure report on a team private-key row"
    rows = [r for r in close["vault"]["rows"] if r["kind"] == "teampriv"]
    vault = {**close["vault"], "rows": [_with_state(r, failed_by=[member]) for r in close["vault"]["rows"]]}
    body = pr.statement_body(pr.CLOSE_STATEMENT, vault_id=VAULT, reporter_id=member,
                             rows=_report_rows([rows[0]["row_id"]], vault["rows"]))
    challenge, header = _signed_statement(name, close, body)
    out.append(proof_refusal(name, close, pr.RECIPIENT_DECIDES, challenge=challenge, vault=vault, body=body,
                             header=header))
    out.append(proof_refusal("a close naming a person with no failure report on the row", close, pr.NO_OPEN_REPORT,
                             vault={**close["vault"], "rows": [{k: v for k, v in r.items() if k != "failed_by"}
                                                               for r in close["vault"]["rows"]]},
                             header=".".join(close["header"])))
    name = "a close of a failure report whose reporter manages the vault's keys"
    vault = {**close["vault"], "managers": [*close["vault"]["managers"], member]}
    challenge, header = _signed_statement(name, close, io.hexjoin(close["body"]))
    out.append(proof_refusal(name, close, pr.REPORTER_MANAGES, challenge=challenge, vault=vault, header=header))
    name = "a close of a failure report on a row of another vault"
    other = second_vault()
    other["rows"] = [_with_state(r, failed_by=[member]) for r in other["rows"]]
    body = pr.statement_body(pr.CLOSE_STATEMENT, vault_id=VAULT, reporter_id=member,
                             rows=_report_rows([other["rows"][0]["row_id"]], other["rows"]))
    challenge, header = _signed_statement(name, close, body)
    out.append(proof_refusal(name, close, pr.NO_SUCH_ROW, challenge=challenge, body=body, header=header,
                             other_vaults=[other]))
    assert value["reporter_id"] == member
    # A real second vault, which the member also holds a key of: its row named under the first vault.
    b_rows = second_vault()["rows"]
    b_named = _report_rows([b_rows[0]["row_id"]], b_rows)
    for name, statement, rows in (
            ("a failure report naming its vault with a row of a second vault", "failed", b_named),
            ("a verification report naming its vault with one of its rows and a row of a second vault", "verified",
             [*json.loads(io.hexjoin(failed["body"]))["rows"], *b_named])):
        body = pr.statement_body(statement, vault_id=VAULT, rows=rows)
        challenge, header = _signed_statement(name, failed, body)
        out.append(proof_refusal(name, failed, pr.NO_SUCH_ROW, challenge=challenge, body=body, header=header,
                                 other_vaults=[second_vault()]))
    name = "a verification report of a row with another holder's failure report open"
    vault = {**team["vault"], "rows": [_with_state(r, failed_by=[PERSON]) if r["kind"] == "team" else r
                                       for r in team["vault"]["rows"]],
             "person_components": [*team["vault"]["person_components"],
                                   {"component_id": COMPONENT, "person_id": PERSON, "status": "active"}]}
    out.append(proof_refusal(name, team, pr.VERIFY_FAILURE_OPEN, vault=vault, header=".".join(team["header"])))
    name = "a statement over a challenge issued to another person"
    challenge = proof_challenge_entry(name, pr.OP_ACCOUNT_STATEMENT, OTHER_PERSON, vault=False)
    mac = statement_proof(challenge, kit["account"], io.hexjoin(kit["body"]))[2]
    out.append(proof_refusal(name, kit, pr.NO_CHALLENGE, challenge=challenge,
                             header=kp.proof_header(challenge["challenge_id"], mac, None, None)))
    # Which stored rows a write may replace (v3, 10 and 10.1).
    header = ".".join(replacing["header"])
    counted = [_with_state(r, verified_by=member) if r["kind"] == "team" else r for r in replacing["vault"]["rows"]]
    out += [
        proof_refusal("a generation back-fill over components of a generation a row of which counts", replacing,
                      pr.COMPONENT_REFUSED, vault=replacing_vault(rows=counted), header=header),
        proof_refusal("a generation back-fill over components its own writer wrote", replacing, pr.COMPONENT_REFUSED,
                      vault=replacing_vault(component_writers=[{"generation": 2, "person_id": PERSON}]),
                      header=header),
        proof_refusal("a generation back-fill over components of a generation with no version-2 value left",
                      replacing, pr.COMPONENT_REFUSED,
                      vault=replacing_vault(version_2_team_keys=[k for k in replacing["vault"]["version_2_team_keys"]
                                                                if k["generation"] != 2],
                                            version_2_team_epochs=[7]), header=header),
        proof_refusal("a back-fill over components of a generation with an epoch that has no version-2 team "
                      "data-key wrap", replacing, pr.COMPONENT_REFUSED,
                      vault=replacing_vault(version_2_team_epochs=[7]), header=header),
    ]
    header = ".".join(regrant["header"])
    stored = [_with_state(r, created_by=PERSON) for r in stored_rows() if r["epoch"] == 3]
    keeps = proof_vault_entry(rows=stored, classical=CLASSICAL_KEYS)
    once = proof_vault_entry(rows=[_with_state(r, failed_by=[member], verified_by=member) for r in stored],
                             classical=CLASSICAL_KEYS, version_2={})
    out += [
        proof_refusal("a re-grant over another member's stored row with no failure report open", regrant,
                      pr.ROW_KEPT, vault=keeps, header=header),
        proof_refusal("a re-grant over another member's once-verified row with their failure report open, once no "
                      "version-2 value is left", regrant, pr.ROW_KEPT, vault=once, header=header),
    ]
    # The direct vault, after protection: the re-grant's rows over the pending person's stored rows.
    direct = by_name[DIRECT_REGRANT_CASE]
    header = ".".join(direct["header"])
    for epoch, when in ((3, "of an earlier epoch"), (DIRECT_EPOCH, "of the current epoch")):
        (wrap,) = [w for w in regrant_wraps() if w["context"]["epoch"] == epoch]
        row = {k: v for k, v in _direct_stored_row(wrap, PENDING_NEW).items() if k != "wrap_case"}
        row["wrap_sha256"] = _sha_of(f"a stored row {when}")
        vault = after_grant(rows=[*direct["vault"]["rows"], _with_state(row, created_by=PERSON)])
        out.append(proof_refusal(f"a re-grant over another member's stored direct row {when}, after protection",
                                 direct, pr.ROW_KEPT, vault=vault, header=header))
    return out


# --------------------------------------------------------------------------------------------------------------
# Row ids, the signed-body check, the header's MACs, and the rules of reports and replacement no other vector holds
# --------------------------------------------------------------------------------------------------------------

SEED_LOST_CASE = "a wrap write: a generation back-fill by the components' own writer, once the generation's seed " \
                 "reaches nobody"
REGRANT_AFTER_CASE = "a wrap write: a re-grant over a member's row never verified, with their own failure report " \
                     "open, after protection"


def foundation_cases() -> list:
    """The components' own writer replaces them when no team private-key row of the generation is served without
    an open failure report (v3, 3.2), a counted team data-key row of the generation not stopping it; and, after
    protection, a manager writes again a member's row that was never verified and on which that member's own
    failure report still stands (v3, 10.1)."""
    member = backfill_member()
    body, sources = backfill_write()
    rows = [_with_state(r, failed_by=[member]) if r["kind"] == "teampriv" else _with_state(r, verified_by=member)
            for r in replacing_vault()["rows"]]
    lost = replacing_vault(rows=rows, component_writers=[{"generation": 2, "person_id": PERSON}])
    regrant, regrant_sources = regrant_write()
    stored = [_with_state(r, created_by=PERSON, failed_by=[member]) for r in stored_rows() if r["epoch"] == 3]
    after = proof_vault_entry(rows=stored, classical=CLASSICAL_KEYS, version_2={})
    return [wrap_write_case(SEED_LOST_CASE, "back-fill", body, sources, lost),
            wrap_write_case(REGRANT_AFTER_CASE, "re-grant", regrant, regrant_sources, after)]


def _non_canonical(mac_text: str) -> str:
    """The same MAC spelled with a non-zero unused bit in its last base64url letter: it decodes to the same bytes."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alphabet.index(mac_text[-1])
    spelled = mac_text[:-1] + alphabet[last | 1]
    assert kp.b64url_decode(spelled) == kp.b64url_decode(mac_text) and spelled != mac_text
    return spelled


def _write_body(rows: list, components: list = ()) -> bytes:
    return pr.wrap_write_body(VAULT, rows, components)


def foundation_refusals(by_name: dict) -> list:
    kit, failed = by_name[KIT_CASE], by_name[FAILURE_CASE]
    backfill, replacing, team = by_name[BACKFILL_WRITE_CASE], by_name[REPLACING_WRITE_CASE], by_name[TEAM_REPORT_CASE]
    member = backfill_member()
    out = []
    # The header: a MAC spelled another way, and a MAC in a place the operation does not use.
    parts = list(kit["header"])
    out.append(proof_refusal("a statement whose identity MAC is spelled with a non-zero unused bit", kit,
                             pr.PROOF_MALFORMED, header=".".join([*parts[:2], _non_canonical(parts[2]), *parts[3:]])))
    out.append(proof_refusal("a statement with a current-key MAC beside its identity MAC", kit, pr.PROOF_MALFORMED,
                             header=".".join([*parts[:3], parts[2], "-"])))
    out.append(proof_refusal("a statement with a new-key MAC beside its identity MAC", kit, pr.PROOF_MALFORMED,
                             header=".".join([*parts[:4], parts[2]])))
    parts = list(backfill["header"])
    out.append(proof_refusal("a back-fill whose current-key MAC is spelled with a non-zero unused bit", backfill,
                             pr.PROOF_MALFORMED, header=".".join([*parts[:3], _non_canonical(parts[3]), "-"])))
    out.append(proof_refusal("a back-fill with a new-key MAC beside its two MACs", backfill, pr.PROOF_MALFORMED,
                             header=".".join([*parts[:4], parts[2]])))
    # The signed body: any spelling but the one compact serialization is malformed, before the challenge is used.
    kit_body = io.hexjoin(kit["body"])
    value = json.loads(kit_body)
    for name, body in (
            ("a kit acknowledgement with its keys in another order",
             json.dumps(dict(reversed(list(value.items()))), separators=(",", ":")).encode()),
            ("a kit acknowledgement with a letter of its statement escaped", kit_body.replace(b"kit-", b"\\u006bit-")),
            ("a kit acknowledgement naming its component in upper case", kit_body.replace(
                COMPONENT.encode(), COMPONENT.upper().encode())),
            ("a kit acknowledgement with its statement key repeated",
             b'{"statement":"kit-acknowledged",' + kit_body[1:])):
        assert body != kit_body
        challenge, header = _signed_statement(name, kit, body)
        out.append(proof_refusal(name, kit, pr.PROOF_MALFORMED, challenge=challenge, body=body, header=header))
    body = io.hexjoin(backfill["body"])
    name = "a back-fill with its vault id key repeated"
    repeated = b'{"vault_id":"' + VAULT.encode() + b'",' + body[1:]
    challenge, header = _signed_write(name, backfill, repeated)
    out.append(proof_refusal(name, backfill, pr.PROOF_MALFORMED, challenge=challenge, body=repeated, header=header))
    # The caller is checked first: a person who holds no key of the vault, whatever the rows they name.
    outsider = account_entry(OTHER_PERSON, OTHER_PERSONS_COMPONENT)
    rows = json.loads(io.hexjoin(failed["body"]))["rows"]
    for name, named in (
            ("a failure report by a person who holds no key of the vault, of a row as it is stored", rows),
            ("a failure report by a person who holds no key of the vault, naming other bytes for a row",
             [{**rows[0], "wrap_sha256": "00" * 32}, *rows[1:]]),
            ("a failure report by a person who holds no key of the vault, of a row the vault does not hold",
             [{**rows[0], "row_id": named_uuid("a row that was deleted")}, *rows[1:]])):
        body = pr.statement_body("failed", vault_id=VAULT, rows=named)
        challenge, header = _signed_statement(name, failed, body, account=outsider)
        out.append(proof_refusal(name, failed, pr.NOT_REPORTABLE, challenge=challenge, account=outsider, body=body,
                                 header=header))
    # A team data-key row is checked with the generation's seed, which reaches its holder only through a team
    # private-key row sealed to their active component: without one, they cannot report it.
    retired = {**team["account"], "components": [{"component_id": MEMBER_COMPONENT, "status": "retired"}]}
    vault = {**team["vault"], "person_components": [{**c, "status": "retired"} if c["person_id"] == member else c
                                                    for c in team["vault"]["person_components"]]}
    name = "a team data-key row reported by a holder of its generation who has no active component"
    challenge, header = _signed_statement(name, team, io.hexjoin(team["body"]), account=retired)
    out.append(proof_refusal(name, team, pr.NOT_REPORTABLE, challenge=challenge, account=retired, vault=vault,
                             header=header))
    # The state pin covers the team generation too, and a manager holds the current generation.
    out.append(proof_refusal("a back-fill after the vault's team generation moved", backfill, pr.PROOF_STALE,
                             vault={**backfill["vault"], "team_epoch": PROOF_TEAM_EPOCH + 1},
                             header=".".join(backfill["header"])))
    out.append(proof_refusal("a back-fill by a manager who does not hold the vault's current generation", backfill,
                             pr.NOT_A_MANAGER,
                             vault={**backfill["vault"], "holders": [{"person_id": PERSON, "generations": [2]},
                                                                     {"person_id": member, "generations": [2, 3]}]},
                             header=".".join(backfill["header"])))
    # Row ids: drawn by the page, checked by the server.
    list2, team5 = backfill_rows()
    second = second_vault()
    for name, rows, base, others in (
            ("a back-fill whose new row takes the id of a row of another vault",
             [{**list2, "row_id": second["rows"][0]["row_id"]}, team5], backfill, [second]),
            ("a back-fill that names two rows by one id", [list2, {**team5, "row_id": list2["row_id"]}], backfill,
             None),
            ("a back-fill that names one row twice under two ids",
             [list2, team5, {**list2, "row_id": named_uuid("a second id for one row")}], backfill, None),
            ("a generation back-fill that names a stored row under a new id",
             [{**list2, "row_id": named_uuid("a new id for a stored row")}, team5], replacing, None),
            ("a generation back-fill that names the member's stored row with another component, under a new id",
             [{**list2, "component": SECOND_COMPONENT, "row_id": named_uuid("a row with another component")},
              team5], replacing, None)):
        body = _write_body(rows, team_components(2, "team generation 2", CLASSICAL_KEYS[2]))
        challenge, header = _signed_write(name, base, body)
        answer = {"a back-fill whose new row takes the id of a row of another vault": pr.ROW_ID_IN_USE,
                  "a generation back-fill that names a stored row under a new id": pr.ROW_ID_NOT_STORED_ROWS,
                  "a generation back-fill that names the member's stored row with another component, under a new id":
                      pr.ROWS_NOT_NAMED}.get(name, pr.PROOF_MALFORMED)
        out.append(proof_refusal(name, base, answer, challenge=challenge, body=body, header=header,
                                 other_vaults=others))
    name = "a back-fill whose new row takes the id of another of the vault's rows"
    held = [_with_state(r, created_by=PERSON) for r in stored_rows() if r["epoch"] == 3]
    vault = {**backfill["vault"], "rows": held}
    body = _write_body([list2, {**team5, "row_id": held[0]["row_id"]}],
                       team_components(2, "team generation 2", CLASSICAL_KEYS[2]))
    challenge, header = _signed_write(name, backfill, body)
    out.append(proof_refusal(name, backfill, pr.ROW_ID_IN_USE, challenge=challenge, vault=vault, body=body,
                             header=header))
    # The withheld seed: the writer may not replace their components while their seed reaches a holder.
    lost = by_name[SEED_LOST_CASE]
    served = [_with_state({k: v for k, v in r.items() if k != "failed_by"}) if r["kind"] == "teampriv" else r
              for r in lost["vault"]["rows"]]
    out.append(proof_refusal("a generation back-fill by the components' own writer while a holder's team "
                             "private-key row of it is served", lost, pr.COMPONENT_REFUSED,
                             vault={**lost["vault"], "rows": served}, header=".".join(lost["header"])))
    after = by_name[REGRANT_AFTER_CASE]
    for name, state in (
            ("a re-grant after protection over a member's row with another person's failure report open",
             {"failed_by": [PERSON]}),
            ("a re-grant after protection over a member's row once verified, with their failure report open",
             {"failed_by": [member], "verified_by": member})):
        rows = [_with_state({k: v for k, v in r.items() if k != "failed_by"}, **state)
                for r in after["vault"]["rows"]]
        out.append(proof_refusal(name, after, pr.ROW_KEPT, vault={**after["vault"], "rows": rows},
                                 header=".".join(after["header"])))
    return out


def foundation_replacements() -> list:
    """A recipient's own row that counts is kept like any other (the counted check comes first); a team data-key row
    that counts is replaced with its generation's components once the generation's seed reaches nobody."""
    member = backfill_member()
    lost = step_vault(list2={"verified_by": member, "failed_by": [member]},
                      list3={"verified_by": member})
    return [
        replacement("a member's write over their own team private-key row that counts",
                    step_vault(own2={"verified_by": PERSON}), "own2", PERSON, pr.VERIFIED_ROW_KEPT),
        replacement("a write over a counted team data-key row of a generation whose components it replaces, once "
                    "the generation's seed reaches nobody", lost, "team5", PERSON, pr.BACKFILL_STORED,
                    replaces_components=True),
        replacement("a write over a counted team data-key row of a generation whose components it replaces, while "
                    "a holder's team private-key row of it is served", step_vault(), "team5", PERSON,
                    pr.VERIFIED_ROW_KEPT, replaces_components=True),
    ]


def foundation_steps() -> list:
    """Reports and the holdings they are made through: the limits with several rows in one report, a new component
    and a key row switched on again, each of which ends a report; and a verification by a person added again."""
    member = backfill_member()
    pending = step_vault(team5={}, team7={})
    team5, team7 = named_uuid("row epoch 5 team data key"), named_uuid("row " + TEAM7)
    list3 = named_uuid("row generation 3 list")
    kept = named_uuid("third holder's key row, kept across a removal")
    other = second_vault()
    other["rows"] = [_with_state(r, failed_by=[member]) for r in other["rows"]]
    return [
        report_steps("a report of two rows, one below the limit of failure reports", pending, [
            (_say(member, "failed", team5), pr.PROOF_ACCEPTED),
            (_say(member, "failed", team7, list3), pr.FAILURE_REPORT_LIMIT),
            (_say(member, "failed", team7), pr.PROOF_ACCEPTED)], limit=2),
        report_steps("a report of two rows by a person one below the limit through a report in another vault",
                     pending, [(_say(member, "failed", team5, team7), pr.FAILURE_REPORT_LIMIT),
                               (_say(member, "failed", team5), pr.PROOF_ACCEPTED)], other_vaults=[other], limit=2),
        report_steps("a failure report on a team data-key row that lapses when its reporter has a new component",
                     pending, [
                         (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED),
                         ({"change": "retire-component", "component_id": THIRD_COMPONENT}, None),
                         ({"change": "new-component", "person_id": THIRD,
                           "component_id": named_uuid("third holder's new component")}, None),
                         (_rewrite(team5, "the team data-key row of epoch 5, written once its report lapsed"),
                          pr.ROW_KEPT),
                         (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED)]),
        report_steps("a failure report whose reporter is removed and whose key rows are switched on again stays "
                     "lapsed", pending, [
                         (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED),
                         ({"change": "remove", "person_id": THIRD}, None),
                         ({"change": "switch-on", "person_id": THIRD, "generation": 2}, None),
                         ({"change": "switch-on", "person_id": THIRD, "generation": 3}, None),
                         (_rewrite(team5, "the team data-key row of epoch 5, written once its report lapsed"),
                          pr.ROW_KEPT),
                         (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED)]),
        report_steps("a failure report whose reporter's key row is switched off and on again stays lapsed", pending, [
            (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED),
            ({"change": "switch-off", "person_id": THIRD, "generation": 2}, None),
            ({"change": "switch-on", "person_id": THIRD, "generation": 2}, None),
            (_rewrite(team5, "the team data-key row of epoch 5, written once its report lapsed"), pr.ROW_KEPT)]),
        report_steps("a failure report whose reporter is added again under the key row they had stays lapsed",
                     pending, [
                         ({"change": "remove", "person_id": THIRD}, None),
                         ({"change": "add", "person_id": THIRD, "generations": [2, 3], "key_row_id": kept}, None),
                         (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED),
                         ({"change": "remove", "person_id": THIRD}, None),
                         ({"change": "add", "person_id": THIRD, "generations": [2, 3], "key_row_id": kept}, None),
                         (_say(PERSON, pr.CLOSE_STATEMENT, team5, reporter_id=THIRD), pr.NO_OPEN_REPORT),
                         (_rewrite(team5, "the team data-key row of epoch 5, written once its report lapsed"),
                          pr.ROW_KEPT),
                         (_say(THIRD, "failed", team5), pr.PROOF_ACCEPTED)]),
        report_steps("a verification by a holder removed and added again counts", pending, [
            ({"change": "remove", "person_id": member}, None),
            (_say(member, "verified", team5), pr.NOT_REPORTABLE),
            ({"change": "switch-on", "person_id": member, "generation": 2}, None),
            ({"change": "switch-on", "person_id": member, "generation": 3}, None),
            (_say(member, "verified", team5), pr.PROOF_ACCEPTED)]),
    ]


# --------------------------------------------------------------------------------------------------------------
# Key proof, 14.5: operation 0x0A, an envelope replacement that retires components
# --------------------------------------------------------------------------------------------------------------

ENVELOPE_RETIRE_CASE = "an envelope replacement that gives up the key in use"
ENVELOPE_RETIRE_WAITING_CASE = "an envelope replacement that retires a waiting key and gives up none"
ENVELOPE_RETIRE_NOTHING_STORED_CASE = ("a restore from an older kit that gives up the key in use, with no envelope "
                                       "stored")
NEW_ENVELOPE = '{"v":2,"name":"the new envelope, with the kept seeds"}'
RETIRED_COMPONENT = named_uuid("a component the new envelope leaves out")
SPENT_COMPONENT = named_uuid("a component retired before")
LOST_VAULT = named_uuid("a vault the person confirmed losing")
OTHER_LOST_VAULT = named_uuid("a vault the server does not find lost")
# The generations of LOST_VAULT that giving up the key in use loses: the server's loss and the base body's.
LOST_GENERATIONS = [2, 3]


def lost_entry(vault_id: str = LOST_VAULT, numbers=None, kind: str = "generations") -> dict:
    """One vault lost, in the form of ``lost_vaults``: its id, then its epochs or its generations."""
    return {"vault_id": vault_id, kind: list(LOST_GENERATIONS if numbers is None else numbers)}


def envelope_retire_values(**changes) -> dict:
    """The base body: it keeps the waiting key, gives up the key in use and confirms the vault that loses, with the
    generations of it that are lost."""
    return {"encrypted_private_key": NEW_ENVELOPE, "replaces": envelope_sha256(), "keeps": [COMPONENT],
            "retires": [RETIRED_COMPONENT], "lost_vaults": [lost_entry()], "gives_up": RETIRED_COMPONENT, **changes}


def envelope_retire_account() -> dict:
    """The caller of 0x0A: the key in use, which the base body gives up; the waiting key it keeps; and a key
    retired before, which no body may name again."""
    return {**account_entry(PERSON), "components": [{"component_id": RETIRED_COMPONENT, "status": "active"},
                                                    {"component_id": COMPONENT, "status": "pending-pop"},
                                                    {"component_id": SPENT_COMPONENT, "status": "retired"}]}


def envelope_retire_check(challenge: dict, account: dict, header: str, body: bytes, now: int, stored: bytes,
                          loss: list) -> str:
    return pr.check_envelope_retire(challenges={challenge["challenge_id"]: proof_challenge(challenge)},
                                    account=proof_account(account), header=header, body=body, now=now,
                                    stored_envelope_sha256=stored, loss=list(loss))


def envelope_retire_case(name: str = ENVELOPE_RETIRE_CASE, values: dict = None, account: dict = None,
                         stored: bytes = b"") -> dict:
    """Operation 0x0A: 14.3's transcript under the operation byte 0x0A, over the body that names the envelope it
    replaces, the new one, the components kept and retired, the vaults lost and the key given up; the identity MAC
    alone. ``loss`` is what the server finds that giving up the key in use would lose; ``stored`` the SHA-256 of
    the stored envelope (None: none is stored)."""
    challenge = proof_challenge_entry(name, pr.OP_ENVELOPE_RETIRE, PERSON, vault=False)
    account = account or envelope_retire_account()
    body = pr.envelope_retire_body(**(values or envelope_retire_values()))
    fields, transcript, mac = statement_proof(challenge, account, body, pr.OP_ENVELOPE_RETIRE)
    header = kp.proof_header(challenge["challenge_id"], mac, None, None)
    stored = envelope_sha256() if stored == b"" else stored
    loss = [lost_entry()]
    answer = envelope_retire_check(challenge, account, header, body, PROOF_NOW, stored, loss)
    assert answer == pr.PROOF_ACCEPTED, answer
    return {"name": name, "kind": "envelope-retire", "op": "0x0a", "route": "0x0a",
            "now": PROOF_NOW, "challenge": challenge, "account": account, "body": io.hexval(body),
            "stored_envelope_sha256": None if stored is None else io.hexval(stored), "loss": loss,
            "transcript_fields": [{"field": n, "hex": io.hexval(v)}
                                  for (n, _), v in zip(pr.ACCOUNT_STATEMENT_TRANSCRIPT_FIELDS, fields)],
            "transcript_sha256": io.hexval(transcript), "mac_identity_b64url": kp.b64url(mac),
            "header": header.split("."), "answer": answer}


def envelope_retire_cases() -> list:
    """The base; a replacement that gives up no key: it retires the waiting key while the key in use stays, and
    confirms no vault, since nothing is sealed to a waiting key, whatever giving up the key in use would lose; and
    the base's restore by an account with no envelope stored, whose body names that with replaces null."""
    waiting = envelope_retire_values(keeps=[RETIRED_COMPONENT], retires=[COMPONENT], lost_vaults=[], gives_up=None)
    return [envelope_retire_case(), envelope_retire_case(ENVELOPE_RETIRE_WAITING_CASE, waiting),
            envelope_retire_case(ENVELOPE_RETIRE_NOTHING_STORED_CASE, envelope_retire_values(replaces=None),
                                 stored=None)]


def _by_id(entries: list) -> list:
    """Vaults lost in ascending order of their ids, the one order of ``lost_vaults``."""
    return sorted(entries, key=lambda entry: entry["vault_id"])


def _body_bytes(value: dict) -> bytes:
    """A body as the browser would write it if it wrote ``value``: compact, in the dictionary's order."""
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def envelope_retire_refusals() -> list:
    base = envelope_retire_case()
    body = io.hexjoin(base["body"])
    stored = io.hexjoin(base["stored_envelope_sha256"])

    def refusal(name, answer, *, challenge=None, body_=None, header=None, stored_=None, account=None, loss=None):
        challenge = challenge or base["challenge"]
        use_body = body if body_ is None else body_
        use_stored = stored if stored_ is None else stored_
        got = envelope_retire_check(challenge, account or base["account"], header, use_body, base["now"],
                                    use_stored, base["loss"] if loss is None else loss)
        assert got == answer, (name, got)
        entry = {"name": name, "kind": "envelope-retire", "case": ENVELOPE_RETIRE_CASE, "route": "0x0a"}
        if challenge is not base["challenge"]:
            entry["challenge"] = challenge
        if body_ is not None:
            entry["body"] = io.hexval(body_)
        if stored_ is not None:
            entry["stored_envelope_sha256"] = io.hexval(stored_)
        if account is not None:
            entry["account"] = account
        if loss is not None:
            entry["loss"] = loss
        entry.update({"header": header.split("."), "answer": answer})
        return entry

    def signed(name, payload, *, op=pr.OP_ENVELOPE_RETIRE, issued=pr.OP_ENVELOPE_RETIRE):
        challenge = proof_challenge_entry(name, issued, PERSON, vault=False)
        mac = statement_proof(challenge, base["account"], payload, op)[2]
        return challenge, kp.proof_header(challenge["challenge_id"], mac, None, None)

    def signed_refusal(name, answer, payload, **state):
        challenge, signed_header = signed(name, payload)
        return refusal(name, answer, challenge=challenge, body_=payload, header=signed_header, **state)

    header = ".".join(base["header"])
    value = json.loads(body)
    out = [refusal("an envelope replacement once the stored envelope has changed", pr.ENVELOPE_CHANGED,
                   header=header, stored_=envelope_sha256("another envelope")),
           refusal("an envelope replacement sent with another body than its MAC was made over", pr.PROOF_FAILED,
                   header=header, body_=pr.envelope_retire_body(**envelope_retire_values(lost_vaults=[])))]
    name = "an envelope replacement whose MAC was made with the operation byte of 0x08"
    challenge, signed_header = signed(name, body, op=pr.OP_ACCOUNT_STATEMENT)
    out.append(refusal(name, pr.PROOF_FAILED, challenge=challenge, header=signed_header))
    name = "an envelope replacement over a challenge issued for operation 0x08"
    challenge, signed_header = signed(name, body, issued=pr.OP_ACCOUNT_STATEMENT)
    out.append(refusal(name, pr.OTHER_OPERATION, challenge=challenge, header=signed_header))
    without = {k: v for k, v in value.items() if k != "gives_up"}
    for name, payload in (
            ("an envelope replacement serialized with spaces", _spaced(body)),
            ("an envelope replacement that retires no component", _body_bytes({**value, "retires": []})),
            ("an envelope replacement with the proof of possession of a new key",
             body[:-1] + b',"pop":"' + base64.b64encode(bytes(48)) + b'"}'),
            ("an envelope replacement naming its hash in upper case",
             body.replace(value["replaces"].encode(), value["replaces"].upper().encode())),
            ("an envelope replacement of five keys, without its list of vaults lost",
             _body_bytes({k: v for k, v in value.items() if k != "lost_vaults"})),
            ("an envelope replacement of seven keys", _body_bytes({**value, "note": "a seventh key"})),
            ("an envelope replacement naming the key it gives up twice", body[:-1] + b',"gives_up":null}'),
            ("an envelope replacement of the first design, without the key it gives up", _body_bytes(without)),
            ("an envelope replacement giving up the string null", _body_bytes({**value, "gives_up": "null"})),
            ("an envelope replacement naming the key it gives up in upper case",
             _body_bytes({**value, "gives_up": RETIRED_COMPONENT.upper()})),
            ("an envelope replacement naming the key it gives up without hyphens",
             _body_bytes({**value, "gives_up": RETIRED_COMPONENT.replace("-", "")})),
            ("an envelope replacement giving up a key it does not retire",
             _body_bytes({**value, "keeps": [COMPONENT, RETIRED_COMPONENT], "retires": [SPENT_COMPONENT]}))):
        out.append(signed_refusal(name, pr.PROOF_MALFORMED, payload))
    out.append(refusal("an envelope replacement with a current-key MAC beside its identity MAC", pr.PROOF_MALFORMED,
                       header=".".join([*base["header"][:3], base["header"][2], "-"])))
    out.append(refusal("an envelope replacement over an expired challenge", pr.NO_CHALLENGE,
                       challenge={**base["challenge"], "expiry": PROOF_NOW}, header=header))
    # Under the account row lock, after the identity MAC, in the order of 14.5. Where a body fails two of these,
    # the earlier answer is given: a change of the order changes an answer below.
    for name, answer, changes in (
            ("an envelope replacement giving up another person's key", pr.GIVES_UP_NOT_IN_USE,
             {"retires": [RETIRED_COMPONENT, OTHER_PERSONS_COMPONENT], "gives_up": OTHER_PERSONS_COMPONENT}),
            ("an envelope replacement giving up a waiting key", pr.GIVES_UP_NOT_IN_USE,
             {"keeps": [], "retires": [COMPONENT, RETIRED_COMPONENT], "gives_up": COMPONENT}),
            ("an envelope replacement giving up a key retired before", pr.GIVES_UP_NOT_IN_USE,
             {"retires": [RETIRED_COMPONENT, SPENT_COMPONENT], "gives_up": SPENT_COMPONENT}),
            ("an envelope replacement retiring the key in use without giving it up", pr.KEY_IN_USE,
             {"lost_vaults": [], "gives_up": None}),
            ("an envelope replacement retiring a key retired before", pr.KEY_IN_USE,
             {"retires": [RETIRED_COMPONENT, SPENT_COMPONENT]}),
            ("an envelope replacement retiring another person's key, and keeping nothing", pr.KEY_IN_USE,
             {"keeps": [], "retires": [RETIRED_COMPONENT, OTHER_PERSONS_COMPONENT]}),
            ("an envelope replacement that neither keeps nor retires the waiting key, and confirms no vault",
             pr.COMPONENTS_NOT_KEPT, {"keeps": [], "lost_vaults": []}),
            ("an envelope replacement giving up the key in use with no vault confirmed",
             pr.LOSS_CONFIRMATION_REQUIRED, {"lost_vaults": []}),
            ("an envelope replacement confirming a vault the server does not find", pr.LOSS_LIST_DIFFERS,
             {"lost_vaults": _by_id([lost_entry(), lost_entry(OTHER_LOST_VAULT)])}),
            ("an envelope replacement retiring a waiting key and confirming a vault", pr.LOSS_LIST_DIFFERS,
             {"keeps": [RETIRED_COMPONENT], "retires": [COMPONENT], "gives_up": None}),
            ("an envelope replacement confirming a generation the server does not find", pr.LOSS_LIST_DIFFERS,
             {"lost_vaults": [lost_entry(numbers=[*LOST_GENERATIONS, LOST_GENERATIONS[-1] + 1])]}),
            ("an envelope replacement whose kind changed after the read, its epochs confirmed and its generations "
             "found", pr.LOSS_LIST_DIFFERS,
             {"lost_vaults": [lost_entry(kind="epochs")]})):
        out.append(signed_refusal(name, answer, pr.envelope_retire_body(**envelope_retire_values(**changes))))
    # The base body, against what the server finds under its locks once something changed after the page's read.
    # Only the same vaults, kinds and numbers are the same loss.
    for name, loss in (
            ("an envelope replacement whose vault lost grew a generation after the read",
             [lost_entry(numbers=[*LOST_GENERATIONS, LOST_GENERATIONS[-1] + 1])]),
            ("an envelope replacement whose vault lost has one generation fewer since the read",
             [lost_entry(numbers=LOST_GENERATIONS[1:])]),
            ("an envelope replacement against a vault lost since the read",
             _by_id([lost_entry(), lost_entry(OTHER_LOST_VAULT)])),
            ("an envelope replacement against a vault whose kind changed after the read, its generations confirmed "
             "and its epochs found", [lost_entry(kind="epochs")])):
        out.append(signed_refusal(name, pr.LOSS_LIST_DIFFERS, body, loss=loss))
    # The one form of lost_vaults: anything else is malformed, before the challenge is looked up.
    entry = lost_entry()
    for name, lost_vaults in (
            ("an envelope replacement naming its vaults lost by id alone, as the first body did", [LOST_VAULT]),
            ("an envelope replacement naming a vault lost with both epochs and generations",
             [{**entry, "epochs": LOST_GENERATIONS}]),
            ("an envelope replacement naming a vault lost with neither epochs nor generations",
             [{"vault_id": LOST_VAULT}]),
            ("an envelope replacement naming a vault lost with no generation", [lost_entry(numbers=[])]),
            ("an envelope replacement naming the generations of a vault lost out of order",
             [lost_entry(numbers=LOST_GENERATIONS[::-1])]),
            ("an envelope replacement naming a generation of a vault lost twice",
             [lost_entry(numbers=[LOST_GENERATIONS[0], *LOST_GENERATIONS])]),
            ("an envelope replacement naming its vaults lost out of order",
             _by_id([lost_entry(), lost_entry(OTHER_LOST_VAULT)])[::-1]),
            ("an envelope replacement naming a vault lost twice", [entry, entry]),
            ("an envelope replacement naming a vault lost by its generations before its id",
             [{"generations": LOST_GENERATIONS, "vault_id": LOST_VAULT}]),
            ("an envelope replacement naming a generation of a vault lost as text",
             [lost_entry(numbers=[str(n) for n in LOST_GENERATIONS])]),
            ("an envelope replacement naming whether a vault is lost in whole", [{**entry, "whole": True}])):
        out.append(signed_refusal(name, pr.PROOF_MALFORMED, _body_bytes({**value, "lost_vaults": lost_vaults})))
    # The same body sent again once it was taken: the envelope stored is now the one it carries, the key it gave up
    # is retired and the waiting key it kept is still waiting. Over a new challenge it is refused before anything
    # else is read, and retires nothing.
    after = {**base["account"], "components": [{"component_id": RETIRED_COMPONENT, "status": "retired"},
                                               {"component_id": COMPONENT, "status": "pending-pop"},
                                               {"component_id": SPENT_COMPONENT, "status": "retired"}]}
    name = "an envelope replacement sent again after it was taken"
    challenge, signed_header = signed(name, body)
    out.append(refusal(name, pr.ENVELOPE_CHANGED, challenge=challenge, header=signed_header, account=after,
                       stored_=hashlib.sha256(NEW_ENVELOPE.encode("utf-8")).digest(), loss=[]))
    return out


def registration_bodies() -> list:
    """The body of operation 0x07, read by the server once the identity MAC has passed."""
    pop = pop_case()
    answer = io.hexjoin(pop["answer"])
    stored = envelope_sha256()
    good = pr.registration_body(COMPONENT, CHALLENGE_ID, answer, stored)
    value = json.loads(good)
    other = envelope_sha256("another envelope")

    def entry(name, body, answer_name, stored_sha=stored):
        got = pr.registration_body_decision(body, stored_sha)
        assert got == answer_name, (name, got)
        return {"name": name, "kind": "registration-body", "case": KEY_PROOF_CASE, "body": io.hexval(body),
                "stored_envelope_sha256": io.hexval(stored_sha), "answer": answer_name}

    def dumped(obj):
        return json.dumps(obj, separators=(",", ":")).encode("ascii")

    return [
        entry("a registration whose stored envelope is another one than the body names", good, pr.ENVELOPE_DIFFERS,
              other),
        entry("a registration naming another envelope's hash", pr.registration_body(COMPONENT, CHALLENGE_ID, answer,
                                                                                    other), pr.ENVELOPE_DIFFERS),
        entry("a registration without the envelope's hash", dumped({k: v for k, v in value.items()
                                                                     if k != "envelope_sha256"}),
              pr.REGISTRATION_MALFORMED),
        entry("a registration whose envelope hash is upper-case hex",
              dumped({**value, "envelope_sha256": value["envelope_sha256"].upper()}), pr.REGISTRATION_MALFORMED),
        entry("a registration whose keys are in another order", dumped(dict(reversed(list(value.items())))),
              pr.REGISTRATION_MALFORMED),
    ]


def later_refusals() -> list:
    by_name = {c["name"]: c for c in [*statement_cases(), *wrap_write_cases(), *direct_cases(), *report_cases(),
                                      *amendment_cases(), *components_first_cases(), *foundation_cases()]}
    return [*later_stores(), *later_counts(), *kit_refusals(by_name), *failure_refusals(by_name),
            *protected_refusals(by_name), *index_refusals(by_name), *link_refusals(by_name), link_open(),
            *survivor_refusals(by_name), *counting_refusals(), *components_retirement(), *registration_bodies(),
            *amendment_refusals(by_name), *report_step_vectors(), *replacement_vectors(), *lost_epoch_vectors(),
            *components_first_vectors(by_name), *v3_only_mark_vectors(), *foundation_refusals(by_name),
            *foundation_replacements(), *foundation_steps(), *envelope_retire_refusals(), *protected_writes(),
            *kept_row_steps(), *loss_lists(), *leavings(), *demotions(), *passings()]


def proof_refusals() -> list:
    by_name = {c["name"]: c for c in [*statement_cases(), *wrap_write_cases(), *direct_cases()]}
    return [*statement_refusals(by_name), *wrap_write_refusals(by_name), *pairing_refusals(by_name),
            *direct_refusals(by_name)]


def refusals() -> list:
    return [*pop_checks(), *pop_opens(), *store_paths(), wrap_epoch(), *lineage_refusals(), *later_pop_checks(),
            *backfill_stores(), *rotation_refusals(), *backfill_counts(), *proof_refusals(), *later_refusals()]


def _head(fixture_id: str) -> dict:
    return {"schema": SCHEMA, "test_only": True, "notice": NOTICE, "format": FORMAT, "spec": list(SPEC),
            "fixture_id": fixture_id, "source_paths": list(SOURCES)}


def documents() -> dict:
    """The two vector files, by file name."""
    return {
        VECTORS: {**_head(VECTORS[:-len(".json")]), "description": list(DESCRIPTION),
                  "keys": [key_entry(n) for n in (PERSON_KEY, OTHER_KEY, TEAM_KEY, ROTATION_TEAM_KEY, PENDING_KEY)],
                  "classical_keys": [{"name": name, "p384_scalar": io.hexval(v3.named_p384_scalar(name))}
                                     for name in (TEAM_CLASSICAL, ROTATION_TEAM_CLASSICAL)],
                  "cases": cases()},
        REFUSALS: {**_head(REFUSALS[:-len(".json")]), "description": list(REFUSALS_DESCRIPTION),
                   "components": components(), "version_2_team_wrap": io.hexval(v2_team_wrap()),
                   "cases": refusals()},
    }


def manifest(target) -> dict:
    """The manifest, made whole here, with the SHA-256 of each file written into ``target``."""
    return {"schema": "dockvault-crypto-manifest-v1", "test_only": True, "notice": NOTICE, "format": FORMAT,
            "vectors": [{"path": name, "sha256": hashlib.sha256((target / name).read_bytes()).hexdigest()}
                        for name in (VECTORS, REFUSALS)]}


def generate(target):
    docs = documents()
    for name, doc in docs.items():
        io.dump(target / name, doc)
    io.dump(target / "manifest.json", manifest(target))
    return len(docs[VECTORS]["cases"]), len(docs[REFUSALS]["cases"])


if __name__ == "__main__":
    made, refused = generate(io.out_dir(FIXTURE))
    print(made, "cases,", refused, "refusals")
