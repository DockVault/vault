"""Make the hybrid-wrap-v3 vectors again with the test-only reference ``tests/hybrid_wrap_v3_reference.py``.

From the repository root:

    python tests/fixtures/crypto/tools/gen_hybrid.py [--out DIR]

It reads the committed vector files, applies the changes below where a file does not hold them yet, seals every
refusal that carries a wrap of its own, and writes the two files and the manifest. Every byte is fixed: run on
its own output it gives the same bytes.

The vault's hybrid team key is a 32-byte seed derived from its name, given with the two halves its expansion
makes (section 2). A positive case is made again from its KEM output when its plaintext changed (the seed record
of a team private-key list is that seed), and sealed again with the library when its context binds another key
than its recipient's: the library's encapsulation is to one key, so the old KEM output no longer stands. A case
that already belongs to its key is kept as it is.

A sealed refusal needs a KEM output, and the library's encapsulation draws its own randomness, which its API
does not take as an input. So the KEM output of a sealed refusal is made here: the ML-KEM-1024 ciphertext of the
case it reads (from that case's committed wrap), and the P-384 point of a one-time key derived from the refusal's
name. The shared secret, so the AEAD key and nonce, differ from the case's, and the reference derives every
byte of the wrap from that KEM output, as a writer whose encapsulation gave it would.

The generation back-fill of a hierarchical vault: the vault of the cases is at team generation 3 (the team key),
and generation 2, which an older epoch belongs to, gets its own hybrid team key later, from its own named seed,
beside its classical team key. Two cases: the team private-key list of generation 2 sealed to a member who holds
it, and the team data key of an epoch of generation 2 sealed to generation 2's hybrid team key, which the seed in
that list opens. Their refusals read them with the other generation's key or context, or read a wrap of the same
epoch sealed to generation 3's key. Each of these wraps is kept while it is still a seal of its plaintext under its
context; one that is not is sealed again with the library.
"""
import base64
import hashlib

import fixture_io as io
import hybrid_wrap_v3_reference as ref
from cryptography.hazmat.primitives import serialization

FIXTURE = "hybrid-wrap-v3"
CASES, REFUSALS = "hybrid-wrap-v3.json", "hybrid-wrap-v3-refusals.json"
TEAM = "team"

# The generation back-fill: generation 2 of the vault and an epoch of it; generation 3 is the current one.
OLDER_TEAM, OLDER_CLASSICAL = "team generation 2", "team classical generation 2"
OLDER_GENERATION, OLDER_EPOCH, CURRENT_GENERATION = 2, 5, 3
BACKFILL_LIST = "team private key of an older generation, back-filled"
BACKFILL_TEAM = "team data key of an older generation, back-filled"
BACKFILL_CASES = (BACKFILL_LIST, BACKFILL_TEAM)
SEALED_TO_CURRENT = "an older epoch sealed to the current team key"
BACKFILL_REFUSALS = (
    "a back-filled team data-key wrap read with the current generation's team key",
    "a back-filled team data-key wrap read as the current generation's",
    SEALED_TO_CURRENT,
    "a back-filled list checked against the current generation's hybrid team key",
    "a back-filled list read as the current generation's",
)

DESCRIPTION = [
    "Version-3 hybrid key wraps (body A: HPKE base mode, KEM MLKEM1024-P384, HKDF-SHA384,",
    "AES-256-GCM), one case per wrap and per shape the document allows. The library sealed each wrap",
    "with its own randomness; the KEM output is the only part chosen by it, and every other byte",
    "follows from the recipient's key and the context: the reference reproduces each wrap from its",
    "KEM output, through ss_pq, ss_t, the shared secret, the key and the base nonce. A key is given",
    "as its two halves, the ML-KEM-1024 seed d || z and the P-384 scalar, each derived from the key's",
    "name. The vault's hybrid team key is also given as its 32-byte seed, derived from its name; its",
    "halves are the seed's expansion (draft-irtf-cfrg-concrete-hybrid-kems, MLKEM1024-P384). The seed",
    "record of each team private-key list is that seed, and the case names the hybrid team key it",
    "expands to (team_key), as it names the classical team key its classical record pairs with.",
]
REFUSALS_DESCRIPTION = [
    "What the reader answers for a wrap it does not open, and the step of the reading order that",
    "answers. Each case reads a case of hybrid-wrap-v3.json, changed by an edit (bytes of the wire,",
    "the suite the row names, the call site, a context value, the reader's key, the stored public key,",
    "or the vault's classical or hybrid team key, null when none is served), or a wrap of its own,",
    "sealed under that case's header, context and key around a plaintext no writer sends. A negative",
    "offset counts from the end. A version-3 call site hands nothing to an older reader: a wire of",
    "another version, or of no version at all, is refused.",
]


def one_time_point(name: str) -> bytes:
    """The P-384 point of the one-time key of a sealed refusal, derived from the refusal's name."""
    base = b"dockvault test-only hybrid-wrap-v3 one-time key " + name.encode("ascii")
    wide = int.from_bytes(hashlib.shake_256(base).digest(ref.P384_SCALAR_BYTES + 16), "big")
    scalar = (wide % (ref.P384_ORDER - 1) + 1).to_bytes(ref.P384_SCALAR_BYTES, "big")
    return ref.p384_point(ref.p384_private(scalar).public_key())


def seeded_key(name: str) -> dict:
    """The entry of a hybrid key made from its 32-byte seed, as the team key is: the seed and its expansion."""
    seed = ref.named_hybrid_seed(name)
    key = ref.HybridKey.from_seed(seed)
    return {"name": name, "seed": io.hexval(seed), "mlkem1024_seed": io.hexval(key.mlkem_seed),
            "p384_scalar": io.hexval(key.p384_scalar), "public_key": io.hexval(key.public_key),
            "public_key_sha384": io.hexval(hashlib.sha384(key.public_key).digest())}


def context_of(case: dict) -> ref.Context:
    context = dict(case["context"])
    context["recipient_key_suite"] = int(context["recipient_key_suite"], 16)
    return ref.Context(**context)


def fill(case: dict, key: ref.HybridKey, blob: bytes):
    """Write every value of a positive case that follows from its wrap's KEM output, the key and the context."""
    wrap, ctx, plaintext = ref.WRAPS[case["kind"]], context_of(case), io.hexjoin(case["plaintext"])
    derived = ref.derive(case["kind"], key, ctx, plaintext, blob[ref.HEADER_BYTES:ref.HEADER_BYTES + ref.ENC_BYTES])
    assert derived["wrap"] == blob
    context = ref.context_bytes(wrap, ctx, key.public_key)
    case["header"] = io.hexval(ref.header(wrap.suite_id, wrap.purpose))
    case["context_bytes"] = io.hexval(context)
    case["context_sha384"] = io.hexval(hashlib.sha384(context).digest())
    for name in ("info", "ss_pq", "ss_t", "shared_secret", "key", "base_nonce"):
        case[name] = io.hexval(derived[name])
    case["wrap_length"] = len(blob)
    case["wrap"] = io.hexval(blob)


def classical_entry(name: str) -> dict:
    scalar = ref.named_p384_scalar(name)
    return {"name": name, "p384_scalar": io.hexval(scalar),
            "public_key": io.hexval(ref.p384_point(ref.p384_private(scalar).public_key()))}


def kept_or_sealed(kind: str, key: ref.HybridKey, ctx: ref.Context, plaintext: bytes, old) -> bytes:
    """A wrap made before (``old``) while it is still the seal of ``plaintext`` to ``key`` under ``ctx``, else a
    new seal by the library."""
    if old is not None:
        enc = old[ref.HEADER_BYTES:ref.HEADER_BYTES + ref.ENC_BYTES]
        if ref.derive(kind, key, ctx, plaintext, enc)["wrap"] == old:
            return old
    return ref.seal(kind, key.public_key, ctx, plaintext)


def wire_of(edit: dict) -> bytes:
    """The wrap that the wire ops of ``io.append_ops`` put in place of a case's."""
    ops = edit["wire"]
    assert ops[0] == {"op": "truncate", "to": 0} and all(op["op"] == "append" for op in ops[1:])
    return b"".join(bytes.fromhex(op["hex"]) for op in ops[1:])


def backfill(vec: dict, keys: dict, kept_cases: dict, kept_refusals: dict) -> list:
    """The generation back-fill: generation 2's keys, its two cases and their refusals. Adds the keys and the cases
    to ``vec`` and gives the refusals."""
    by_name = {c["name"]: c for c in vec["cases"]}
    current_list = by_name["team private key, with the classical key"]
    vault, member = current_list["context"]["subject_id"], current_list["context"]["recipient_id"]
    vec["keys"].append(seeded_key(OLDER_TEAM))
    vec["classical_keys"].append(classical_entry(OLDER_CLASSICAL))
    older = ref.HybridKey.from_seed(ref.named_hybrid_seed(OLDER_TEAM))
    keys[OLDER_TEAM] = older

    def make(name, kind, recipient_key, ctx, plaintext, extra):
        wrap = ref.WRAPS[kind]
        old = io.hexjoin(kept_cases[name]["wrap"]) if name in kept_cases else None
        blob = kept_or_sealed(kind, keys[recipient_key], ctx, plaintext, old)
        case = {"name": name, "kind": kind, "suite": f"0x{wrap.suite_id:04x}", "purpose": wrap.purpose,
                "label": wrap.label, "recipient_key": recipient_key,
                "context": {"subject_type": ctx.subject_type, "subject_id": ctx.subject_id,
                            "recipient_type": ctx.recipient_type, "recipient_id": ctx.recipient_id,
                            "recipient_key_suite": f"0x{ctx.recipient_key_suite:04x}",
                            "recipient_generation": ctx.recipient_generation, "epoch": ctx.epoch},
                **extra, "plaintext": io.hexval(plaintext)}
        fill(case, keys[recipient_key], blob)
        vec["cases"].append(case)
        return case

    records = [ref.KeyRecord(ref.KEY_SUITE_P384, OLDER_GENERATION, ref.p384_pkcs8(ref.named_p384_scalar(
        OLDER_CLASSICAL))), ref.KeyRecord(ref.KEY_SUITE_HYBRID, OLDER_GENERATION, ref.named_hybrid_seed(OLDER_TEAM))]
    list_ctx = ref.Context("vault", vault, "user", member, ref.KEY_SUITE_HYBRID,
                           current_list["context"]["recipient_generation"], OLDER_GENERATION)
    make(BACKFILL_LIST, "teampriv", "member", list_ctx, ref.encode_records(records), {
        "records": [{"key_suite_id": f"0x{r.key_suite_id:04x}", "generation": r.generation,
                     "secret": io.hexval(r.secret)} for r in records],
        "classical_key": OLDER_CLASSICAL, "team_key": OLDER_TEAM})
    data_key = hashlib.shake_256(b"dockvault test-only hybrid-wrap-v3 data key of epoch %d" % OLDER_EPOCH).digest(32)
    team_ctx = ref.Context("vault", vault, "team", vault, ref.KEY_SUITE_HYBRID, OLDER_GENERATION, OLDER_EPOCH)
    make(BACKFILL_TEAM, "team", OLDER_TEAM, team_ctx, data_key, {})

    # The same epoch's data key sealed to the current generation's team key, under the context a writer that
    # chose that key would bind: what a reader of generation 2 is handed in place of the back-filled wrap.
    current_ctx = ref.Context("vault", vault, "team", vault, ref.KEY_SUITE_HYBRID, CURRENT_GENERATION, OLDER_EPOCH)
    old = wire_of(kept_refusals[SEALED_TO_CURRENT]["edit"]) if SEALED_TO_CURRENT in kept_refusals else None
    to_current = kept_or_sealed("team", keys[TEAM], current_ctx, data_key, old)

    refusals = [
        {"name": BACKFILL_REFUSALS[0], "case": BACKFILL_TEAM, "edit": {"key": TEAM},
         "answer": ref.WRAP_FAILED, "step": "open"},
        {"name": BACKFILL_REFUSALS[1], "case": BACKFILL_TEAM,
         "edit": {"context": {"recipient_generation": CURRENT_GENERATION}, "key": TEAM},
         "answer": ref.WRAP_FAILED, "step": "open"},
        {"name": SEALED_TO_CURRENT, "case": BACKFILL_TEAM, "edit": {"wire": io.append_ops(to_current)},
         "answer": ref.WRAP_FAILED, "step": "open"},
        {"name": BACKFILL_REFUSALS[3], "case": BACKFILL_LIST, "edit": {"team_key": TEAM},
         "answer": ref.WRAP_FAILED, "step": "plaintext"},
        {"name": BACKFILL_REFUSALS[4], "case": BACKFILL_LIST, "edit": {"context": {"epoch": CURRENT_GENERATION}},
         "answer": ref.WRAP_FAILED, "step": "open"},
    ]
    # Each answer is the reference's.
    classical = {k["name"]: io.hexjoin(k["public_key"]) for k in vec["classical_keys"]}
    for r in refusals:
        case, edit = {c["name"]: c for c in vec["cases"]}[r["case"]], r["edit"]
        blob = wire_of(edit) if "wire" in edit else io.hexjoin(case["wrap"])
        ctx = context_of({"context": {**case["context"], **edit.get("context", {})}})
        team = edit.get("team_key", case.get("team_key"))
        try:
            ref.open_wrap(case["kind"], int(case["suite"], 16), blob, ctx, keys[edit.get("key", case["recipient_key"])],
                          classical_public_key=classical.get(case.get("classical_key")),
                          team_public_key=keys[team].public_key if team else None)
        except ref.Refused as refused:
            assert (refused.answer, refused.step) == (r["answer"], r["step"]), r["name"]
        else:
            raise AssertionError(r["name"])
    return refusals


def generate(target):
    source = io.CRYPTO / FIXTURE
    vec, refu = io.load(source / CASES), io.load(source / REFUSALS)
    # The generation back-fill is made again at the end, from what a run before made of it.
    kept_cases = {c["name"]: c for c in vec["cases"] if c["name"] in BACKFILL_CASES}
    kept_refusals = {r["name"]: r for r in refu["cases"] if r["name"] in BACKFILL_REFUSALS}
    vec["cases"] = [c for c in vec["cases"] if c["name"] not in BACKFILL_CASES]
    vec["keys"] = [k for k in vec["keys"] if k["name"] != OLDER_TEAM]
    vec["classical_keys"] = [k for k in vec["classical_keys"] if k["name"] != OLDER_CLASSICAL]
    refu["cases"] = [r for r in refu["cases"] if r["name"] not in BACKFILL_REFUSALS]
    by_name = {c["name"]: c for c in vec["cases"]}
    # The team key is made from its seed; the other keys stay as their halves.
    vec["keys"] = [seeded_key(TEAM) if k["name"] == TEAM else k for k in vec["keys"]]
    keys = {k["name"]: ref.HybridKey(io.hexjoin(k["mlkem1024_seed"]), io.hexjoin(k["p384_scalar"]))
            for k in vec["keys"]}
    team_seed = io.hexjoin([k for k in vec["keys"] if k["name"] == TEAM][0]["seed"])
    classical = {k["name"]: io.hexjoin(k["p384_scalar"]) for k in vec["classical_keys"]}

    with_classical = by_name["team private key, with the classical key"]
    # The seed record the committed lists hold: the team seed once this tool has run, another before.
    held_seed = io.hexjoin([r for r in with_classical["records"] if r["key_suite_id"] == "0x0102"][0]["secret"])

    # The positive cases: the hybrid seed alone is no longer a team private-key list; each other list holds the
    # team seed and names the hybrid team key it expands to.
    alone = "team private key, the hybrid seed alone"
    by_name.pop(alone, None)
    vec["cases"] = [c for c in vec["cases"] if c["name"] != alone]
    for at, case in enumerate(vec["cases"]):
        if case["kind"] == "teampriv":
            for record in case["records"]:
                if record["key_suite_id"] == "0x0102":
                    record["secret"] = io.hexval(team_seed)
            case["plaintext"] = io.hexval(ref.encode_records(
                [ref.KeyRecord(int(r["key_suite_id"], 16), r["generation"], io.hexjoin(r["secret"]))
                 for r in case["records"]]))
            case.pop("seed_expansion", None)
            case.pop("team_key", None)
            items = list(case.items())
            where = [name for name, _ in items].index("classical_key") + 1
            case = dict(items[:where] + [("team_key", TEAM)] + items[where:])
            vec["cases"][at] = by_name[case["name"]] = case
        key, blob = keys[case["recipient_key"]], io.hexjoin(case["wrap"])
        enc = blob[ref.HEADER_BYTES:ref.HEADER_BYTES + ref.ENC_BYTES]
        derived = ref.derive(case["kind"], key, context_of(case), io.hexjoin(case["plaintext"]), enc)["wrap"]
        if derived == blob:
            continue
        if io.hexjoin(case["context_bytes"]) != ref.context_bytes(ref.WRAPS[case["kind"]], context_of(case),
                                                                    key.public_key):
            # Sealed to another key: the KEM output was encapsulated to that key, so the library seals again.
            derived = ref.seal(case["kind"], key.public_key, context_of(case), io.hexjoin(case["plaintext"]))
        fill(case, key, derived)
    vec["description"] = list(DESCRIPTION)

    # The case was replaced above when its list changed: read it again.
    with_classical = by_name["team private key, with the classical key"]
    team_scalar = classical[with_classical["classical_key"]]
    canonical = ref.p384_pkcs8(team_scalar)
    sec1 = ref.p384_private(team_scalar).private_bytes(serialization.Encoding.DER,
                                                       serialization.PrivateFormat.TraditionalOpenSSL,
                                                       serialization.NoEncryption())
    # PKCS#8 holding an ECPrivateKey of version 1 with the scalar alone: no parameters, no public key.
    inner = bytes.fromhex("3035020101" + "0430") + team_scalar
    no_public = bytes.fromhex("304e020100301006072a8648ce3d020106052b81040022" + "0437") + inner
    assert serialization.load_der_private_key(no_public, None).private_numbers().private_value == \
        int.from_bytes(team_scalar, "big")

    def records(*items):
        return ref.encode_records([ref.KeyRecord(s, 3, secret) for s, secret in items])

    def padded(plaintext: bytes) -> bytes:
        """A team private-key list below the least list size is refused for its length before it is opened; so a
        list that breaks a rule of section 8 carries a record of a key type the reader skips (0x0106, the highest id
        any list here holds) until it is that size, and the rule it breaks is what the reader answers."""
        short = ref.MIN_KEY_LIST - len(plaintext)
        if short <= 0:
            return plaintext
        return plaintext + records((0x0106, b"\x06" * max(1, short - ref.RECORD_HEAD_BYTES)))

    def sealed(name, case, plaintext, answer="WRAP_INVALID"):
        # The wrap is sealed below, with every other sealed refusal.
        return {"name": name, "case": case["name"], "plaintext": io.hexval(plaintext), "wrap": None,
                "answer": answer, "step": "plaintext"}

    v2 = io.load(io.CRYPTO / "direct-wrap-v2" / "direct-wrap-v2-baseline.json")
    v2_wrap = base64.b64decode(v2["expected"]["wrapped_dek_b64"])
    legacy = io.load(io.CRYPTO / "v0.10.0" / "zk-direct-dek-wrap-legacy.json")
    legacy_wrap = base64.b64decode(legacy["expected"]["wrapped_dek_b64"])
    assert (len(v2_wrap), v2_wrap[4], len(legacy_wrap)) == (68, 2, 40)

    present = {r["name"] for r in refu["cases"]}
    out = []

    def add(entry):
        """A refusal this tool adds after the one being read: once; on a second run it stands in the list."""
        if entry["name"] not in present:
            out.append(entry)

    for r in refu["cases"]:
        name = r["name"]
        if "route" in r:
            del r["route"]
            r["answer"], r["step"] = "WRAP_INVALID", "version"
        if name == "a suite no build has":
            r["name"] = "the wire names a suite no build has, the row another"
        if name in ("a team recipient", "the classical key suite", "a note link's subject type"):
            r["answer"], r["step"] = "WRAP_INVALID", "context"
        if name == "the vault lists a classical team key and the list has none":
            # The list of the earlier positive case "the hybrid seed alone", sealed under the same context.
            add(sealed("a list with no classical record", with_classical, padded(records((0x0102, team_seed)))))
            add({"name": "no classical team component is served", "case": with_classical["name"],
                 "edit": {"classical_key": None}, "answer": "WRAP_INVALID", "step": "context"})
            continue
        if "wrap" in r and by_name[r["case"]]["kind"] == "teampriv":
            plain = io.hexjoin(r["plaintext"])
            if held_seed != team_seed:
                # A list holds the team seed (or, for a seed of 31 bytes, its first 31) and breaks only its rule.
                plain = plain.replace(held_seed, team_seed).replace(held_seed[:31], team_seed[:31])
                r["plaintext"] = io.hexval(plain)
            if padded(plain) != plain:
                r = sealed(name, by_name[r["case"]], padded(plain), r["answer"])
        out.append(r)
        if name == "no classical team component is served":
            add({"name": "no hybrid team component is served", "case": with_classical["name"],
                 "edit": {"team_key": None}, "answer": "WRAP_INVALID", "step": "context"})
        if name == "version 2":
            add({"name": "a version-2 direct wrap in a row of the version-3 suite", "case": "direct",
                 "edit": {"wire": io.append_ops(v2_wrap)}, "answer": "WRAP_INVALID", "step": "version"})
            add({"name": "a 40-byte legacy data-key wrap in a row of the version-3 suite", "case": "direct",
                 "edit": {"wire": io.append_ops(legacy_wrap)}, "answer": "WRAP_INVALID", "step": "version"})
        if name == "the row and the wire name a later suite":
            add({"name": "the row and the wire name a version-2 suite", "case": "direct",
                 "edit": {"wire": [{"op": "set", "at": 6, "hex": "0203"}], "expected_suite": "0x0203"},
                 "answer": "WRAP_INVALID", "step": "suite"})
        if name == "a classical key that is not the team's":
            add(sealed("a team seed that gives another key", with_classical,
                       records((0x0101, canonical), (0x0102, ref.named_hybrid_seed("not the team"))), "WRAP_FAILED"))
            add(sealed("a classical key in SEC1 form", with_classical,
                       padded(records((0x0101, sec1), (0x0102, team_seed)))))
            add(sealed("a classical key in PKCS#8 without its public key", with_classical,
                       padded(records((0x0101, no_public), (0x0102, team_seed)))))
            add(sealed("a record of the id 0x0000", with_classical,
                       records((0x0000, b"\x01" * 16), (0x0101, canonical), (0x0102, team_seed))))
            add(sealed("a record of a wrap suite's id", with_classical,
                       records((0x0101, canonical), (0x0102, team_seed), (0x0204, b"\x02" * 16))))
        if name == "a token with an encoded surrogate":
            add(sealed("a token that begins with the byte-order mark", by_name["note link token"],
                       ref.UTF8_BOM + b"token"))

    # Every refusal with a wrap of its own: sealed to its case's key, under its case's context.
    for r in out:
        if "wrap" not in r:
            continue
        case = by_name[r["case"]]
        ct_pq = io.hexjoin(case["wrap"])[ref.HEADER_BYTES:ref.HEADER_BYTES + ref.MLKEM1024_CT_BYTES]
        enc = ct_pq + one_time_point(r["name"])
        derived = ref.derive(case["kind"], keys[case["recipient_key"]], context_of(case), io.hexjoin(r["plaintext"]),
                             enc)
        r["wrap"] = io.hexval(derived["wrap"])
    refu["cases"] = out + backfill(vec, keys, kept_cases, kept_refusals)
    refu["description"] = list(REFUSALS_DESCRIPTION)

    io.dump(target / CASES, vec)
    io.dump(target / REFUSALS, refu)
    io.repin(source, target)
    return len(vec["cases"]), len(refu["cases"])


if __name__ == "__main__":
    cases, refusals = generate(io.out_dir(FIXTURE))
    print(cases, "cases,", refusals, "refusals")
