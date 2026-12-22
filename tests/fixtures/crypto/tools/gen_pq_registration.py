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

DESCRIPTION = [
    "Registering a hybrid key and the rules around it. The proof of possession: the context of ten",
    "fields, the 58-byte info, the challenge sealed to the component's key (body A with no header,",
    "enc || ct) and the answer HMAC-SHA384(c, context). The identity proof of operation 0x07 for the",
    "same challenge id, its transcript and identity MAC. A direct wrap sealed for an earlier epoch, the",
    "way a back-filled wrap is. The lineage tag of a hierarchical rotation into an epoch that has only",
    "a 0x0213 wrap, which binds SHA-256 of that whole blob, and its control, an epoch that keeps its",
    "version-2 wrap. Every key is made from a named 32-byte seed. A KEM output is the ML-KEM-1024",
    "ciphertext of a fixed message and the point of a fixed one-time P-384 key; every other byte",
    "follows from it and the recipient's key.",
]
REFUSALS_DESCRIPTION = [
    "What each check answers. pop-check: the server's check of a proof of possession, from the stored",
    "challenge row, the component rows, the request and the time; the expected answer is computed from",
    "the row's values, never the request's (answered_over is what the request's answer was made over).",
    "used_after is the row's used flag after the check. pop-open: the sealed challenge does not open.",
    "store-path: a version-2 store path given a wrap, decided by its header. wrap-epoch: a wrap read",
    "with another epoch in its context. lineage: a member's check of a lineage tag, where the wrap it",
    "binds comes from what the vault holds for the next epoch and never from the request.",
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


def key_proof_case() -> dict:
    fixed = kp._FIXED
    identity = kp.private_from_scalar(fixed["identity_scalar_hex"])
    server = kp.private_from_scalar(fixed["server_scalar_hex"])
    public_key = _key(PERSON_KEY).public_key
    body = pr.registration_body(COMPONENT, CHALLENGE_ID, pr.pop_answer(challenge(), pop_context()))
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


def cases() -> list:
    return [pop_case(), key_proof_case(), earlier_case(), lineage_case(V3_ONLY_CASE, None),
            lineage_case(DUAL_CASE, v2_team_wrap())]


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
        pop_check("an answer one byte short", pr.MAC_MISMATCH, changed=lambda a: a[:-1]),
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


def refusals() -> list:
    return [*pop_checks(), *pop_opens(), *store_paths(), wrap_epoch(), *lineage_refusals()]


def _head(fixture_id: str) -> dict:
    return {"schema": SCHEMA, "test_only": True, "notice": NOTICE, "format": FORMAT, "spec": list(SPEC),
            "fixture_id": fixture_id, "source_paths": list(SOURCES)}


def documents() -> dict:
    """The two vector files, by file name."""
    return {
        VECTORS: {**_head(VECTORS[:-len(".json")]), "description": list(DESCRIPTION),
                  "keys": [key_entry(n) for n in (PERSON_KEY, OTHER_KEY, TEAM_KEY)],
                  "classical_keys": [{"name": TEAM_CLASSICAL,
                                      "p384_scalar": io.hexval(v3.named_p384_scalar(TEAM_CLASSICAL))}],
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
