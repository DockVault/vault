"""Make the signed-statements-v1 vectors again with the test-only reference ``tests/signed_statements_reference.py``.

From the repository root:

    python tests/fixtures/crypto/tools/gen_statements.py [--out DIR]

It reads the committed vector files, applies the changes below where a file does not hold them yet, signs every
key epoch, reset, key bundle and vault suite case and every signed refusal again, and writes the two files and
the manifest. The signatures use deterministic nonces (RFC 6979), and every key is derived from its name, so every
byte is fixed: run on its own output it gives the same bytes.
"""
import hashlib

import fixture_io as io
import signed_statements_reference as ref
import zk_key_proof_reference as zk

FIXTURE = "signed-statements-v1"
CASES, REFUSALS = "signed-statements-v1.json", "signed-statements-v1-refusals.json"

HIGHEST_PURPOSE = "Its previous epoch has no key epoch statement (made before statements): 48 zero bytes say so."
WRAP_DECISIONS_DESCRIPTION = [
    "wrap_decisions: what a build that implements the suites listed decides for a verified vault suite or key",
    "epoch statement before it wraps (section 8.1): wrap, or unsupported, never a fallback to what it knows.",
]
VAULT_SUITE_FIELDS = {
    "a vault suite state of 2": ("vault suite key types out of order", {"key_suites": ["0x0103", "0x0102"]}),
    "a vault suite for the classical key": ("a vault suite listing the classical key", {"key_suites": ["0x0101"]}),
    "a vault suite for a signature suite": ("a vault suite listing a signature suite", {"key_suites": ["0x0c01"]}),
    "a vault suite for a wrap suite": ("a vault suite listing a wrap suite", {"key_suites": ["0x0204"]}),
    "a vault suite for key suite 0xffff": ("a vault suite listing key suite 0xffff", {"key_suites": ["0xffff"]}),
}
VERIFY_KEYS = ("expected_type", "signer", "signer_public_key", "signer_id", "signer_generation", "signer_suite",
               "expect", "after_sequence", "after_epoch", "accepted_digest", "served_keys", "strongest_suite",
               "pinned_generation")
IMPLEMENTED_TODAY = ["0x0101", "0x0203", "0x0212", "0x0222", "0x0231", "0x0241", "0x0251"]
WITH_HYBRID = sorted(IMPLEMENTED_TODAY + ["0x0102", "0x0204", "0x0213", "0x0223", "0x0232", "0x0242"])


def suite_of(text):
    return int(text, 16)


def p384_of(name):
    return ref.SigningKey(ref.named_scalar("component " + name)).point


def stand_in(name):
    return hashlib.shake_256(b"dockvault-public-test-stand-in-key\x00" + name.encode()).digest(64)


def apply(raw, ops):
    b = bytearray(raw)
    for op in ops:
        at = op.get("at")
        if at is not None and at < 0:
            at += len(b)
        value = io.hexjoin(op["hex"]) if "hex" in op else None
        if op["op"] == "set":
            b[at:at + len(value)] = value
        elif op["op"] == "truncate":
            del b[op["to"] if op["to"] >= 0 else len(b) + op["to"]:]
        elif op["op"] == "append":
            b += value
        elif op["op"] == "insert":
            b[at:at] = value
        elif op["op"] == "delete":
            del b[at:at + op["count"]]
        elif op["op"] == "pad":
            b += bytes(op["to"] - len(b))
        else:
            raise AssertionError(op)
    return bytes(b)


def generate(target):
    source = io.CRYPTO / FIXTURE
    vec, refu = io.load(source / CASES), io.load(source / REFUSALS)
    cases = {c["name"]: c for c in vec["cases"]}

    # --- the keys --------------------------------------------------------------------------------------------------

    def add_public(name, suite, made, raw):
        entry = {"name": name, "key_suite": suite, "made": made, "public_key": io.hexval(raw)}
        # Before the signing keys' public points, as the file lists them.
        first_signing = next(k["name"] for k in vec["public_keys"] if k["made"] == "the signing key's public point")
        io.place(vec["public_keys"], entry, before=first_signing)

    add_public("direct proof key epoch 4", "0x0101", "a P-384 point from its name",
               p384_of("direct proof key epoch 4"))
    for suite in ("0x0103", "0x0104", "0x0105", "0x0106", "0x01f0"):
        name = f"stand-in {suite} 2"
        add_public(name, suite, "a stand-in: a statement binds a key only by its hash", stand_in(name))
    io.place(vec["data_keys"], {"name": "vault epoch 4", "key": hashlib.shake_256(
        b"dockvault-public-test-data-key\x00" + b"vault epoch 4").digest(32).hex()})
    public = {k["name"]: io.hexjoin(k["public_key"]) for k in vec["public_keys"]}
    data_keys = {d["name"]: io.hexjoin(d["key"]) for d in vec["data_keys"]}
    signing = {k["name"]: ref.SigningKey(int.from_bytes(io.hexjoin(k["scalar"]), "big")) for k in vec["signing_keys"]}

    def fields_of(statement_type, values):
        out, codecs = {}, dict(ref.FIELDS[statement_type])
        for name, value in values.items():
            codec = codecs[name]
            if codec in ("hash", "check"):
                out[name] = io.hexjoin(value)
            elif codec == "u16":
                out[name] = suite_of(value)
            elif codec == "team-components":
                out[name] = [{"role": e["role"], "key_suite": suite_of(e["key_suite"]),
                              "key_hash": ref.key_hash(public[e["public_key"]])} for e in value]
            elif codec in ("wrap-suites", "key-suites"):
                out[name] = [suite_of(s) for s in value]
            elif codec == "bundle-components":
                out[name] = [{"key_suite": suite_of(e["key_suite"]), "generation": e["generation"],
                              "key_hash": ref.key_hash(public[e["public_key"]])} for e in value]
            else:
                out[name] = value
        return out

    def signer_block(case):
        return {"signer_id": case["signer"]["user_id"], "signer_generation": case["signer"]["generation"],
                "signer_key_hash": signing[case["signer"]["key"]].key_hash}

    def ordered(statement_type, values):
        return {name: values[name] for name, _codec in ref.FIELDS[statement_type]}

    def sign_case(case):
        statement_type = ref.TYPE_BY_NAME[case["type"]]
        case["fields"] = ordered(statement_type, case["fields"])
        unsigned = ref.encode_unsigned(statement_type, suite_of(case["suite"]), signer_block(case),
                                       fields_of(statement_type, case["fields"]))
        signature = ref.sign_message(signing[case["signer"]["key"]], ref.message(statement_type, unsigned))
        case.update({"header": unsigned[:8].hex(), "unsigned": io.hexval(unsigned),
                     "message_length": len(ref.message(statement_type, unsigned)),
                     "digest": io.hexval(ref.digest(statement_type, unsigned)), "signature": io.hexval(signature),
                     "length": len(unsigned) + len(signature)})
        ref.verify(unsigned + signature, expected_type=statement_type,
                   signer=ref.SignerKey(case["signer"]["user_id"], case["signer"]["generation"],
                                        signing[case["signer"]["key"]].point))
        return case

    def put_case(case, **where):
        io.place(vec["cases"], case, **where)
        cases[case["name"]] = case

    # --- the cases -------------------------------------------------------------------------------------------------

    direct = cases["key epoch, direct"]
    put_case({
        "name": "key epoch, direct, before a reset",
        "purpose": ["The epoch a later reset leaves: a direct vault at epoch 4, whose statement the reset names."],
        "type": "key epoch", "suite": "0x0c01", "signer": dict(direct["signer"]),
        "fields": {"vault_id": direct["fields"]["vault_id"], "mode": 1, "epoch": 4, "team_generation": 0,
                   "key_check": zk.dek_check(data_keys["vault epoch 4"], direct["fields"]["vault_id"], 4).hex(),
                   "components": [{"role": 2, "key_suite": "0x0101", "public_key": "direct proof key epoch 4"}],
                   "wrap_suites": list(direct["fields"]["wrap_suites"])},
        "data_key": "vault epoch 4",
    }, before="key epoch after a reset")
    for name in [c["name"] for c in vec["cases"] if c["type"] == "key epoch"]:
        sign_case(cases[name])

    reset = cases["reset"]
    reset["fields"]["previous_epoch_statement"] = cases["key epoch, direct, before a reset"]["digest"]
    reset["previous_epoch_statement_of"] = "key epoch, direct, before a reset"
    reset["purpose"] = [
        "The owner resets the direct vault from epoch 4 to 5, naming the key epoch statement of each: the one it",
        "resets and the one it installs.",
    ]
    highest = cases["reset from the highest epoch it can"]
    highest["fields"]["previous_epoch_statement"] = io.hexval(ref.NO_STATEMENT)
    if HIGHEST_PURPOSE not in highest["purpose"]:
        highest["purpose"] = list(highest["purpose"]) + [HIGHEST_PURPOSE]
    for case in (reset, highest):
        case["fields"]["new_epoch_statement"] = cases[case["new_epoch_statement_of"]]["digest"]
        sign_case(case)

    most = cases["key bundle, the most it holds"]
    kept = [e for e in most["fields"]["components"]
            if e["key_suite"] not in ("0x0c02", "0x0c03", "0x0c04", "0x0c05", "0x0c06")]
    for suite in ("0x0103", "0x0104", "0x0105", "0x0106", "0x01f0"):
        entry = {"key_suite": suite, "generation": 2, "public_key": f"stand-in {suite} 2"}
        if entry not in kept:
            kept.append(entry)
    most["fields"]["components"] = sorted(kept, key=lambda e: (suite_of(e["key_suite"]), e["generation"]))
    most["purpose"] = [
        "Sixteen components, the most a bundle holds, signed at the highest generation and sequence: a key of every",
        ("type, at two generations where it can, one the registry does not list, and its own signing key, "
         "beside which"),
        "a bundle of the highest generation names no other.",
    ]
    for name in [c["name"] for c in vec["cases"] if c["type"] == "key bundle"]:
        sign_case(cases[name])

    for name, suites in (("vault suite on", ["0x0102"]), ("vault suite off", []),
                         ("vault suite on, by an administrator", ["0x0102"])):
        fields = cases[name]["fields"]
        fields.pop("key_suite", None)
        fields.pop("state", None)
        fields["key_suites"] = suites
    cases["vault suite on"]["purpose"] = ["The owner turns the hybrid key type on for the vault: the list of the key",
                                          "types that are on is the hybrid one."]
    cases["vault suite off"]["purpose"] = ["The owner turns it off again: no key type but the account key is on, an",
                                           "empty list."]
    put_case({
        "name": "vault suite, two key types on",
        "purpose": [("Two key types on, one the registry does not list: each statement names every key type "
                     "that is on,"),
                    "so the latest is the whole state."],
        "type": "vault suite", "suite": "0x0c01", "signer": dict(cases["vault suite on"]["signer"]),
        "fields": {"vault_id": cases["vault suite on"]["fields"]["vault_id"], "key_suites": ["0x0102", "0x01f0"],
                   "sequence": 3},
    })
    for name in [c["name"] for c in vec["cases"] if c["type"] == "vault suite"]:
        sign_case(cases[name])
    vec["description"] = [
        "Signed statements of version 1 made by the test-only reference: two of each type at least, and for the key",
        "epoch statement, the key bundle and the vault suite statement the most a statement holds or more than one",
        "entry. Every signing key and data key is derived from its name, and so is every component's public key: a",
        "P-384 point, a hybrid public key, or a stand-in where a statement binds a key type only by its hash. The",
        ("signatures use deterministic nonces, so the reference signs each again to the same bytes; a "
         "writer's nonces"),
        "are random, and a verifier cannot tell. Nothing here is secret.",
    ]

    # --- the refusals ----------------------------------------------------------------------------------------------

    def signed_statement(refusal):
        case = cases[refusal["case"]]
        statement_type = ref.TYPE_BY_NAME[case["type"]]
        fields = fields_of(statement_type, case["fields"])
        fields.update(fields_of(statement_type, refusal.get("fields", {})))
        signer = signer_block(case)
        for name, value in refusal.get("signer_fields", {}).items():
            signer[name] = ref.key_hash(public[value]) if name == "signer_key_hash" else value
        unsigned = apply(ref.encode_unsigned(statement_type, ref.SIG_ECDSA_P384_SHA384, signer, fields),
                         refusal.get("unsigned", []))
        prefix = refusal.get("prefix", case["type"])
        if prefix == "none":
            message = unsigned
        elif prefix == "no zero byte":
            message = ref.PREFIXES[statement_type] + unsigned
        else:
            message = ref.PREFIXES[ref.TYPE_BY_NAME[prefix]] + b"\x00" + unsigned
        key = signing[refusal.get("signed_by", case["signer"]["key"])]
        return unsigned + ref.sign_message(key, message, hash_name=refusal.get("hash", "sha384"))

    present = {r["name"] for r in refu["cases"]}
    out = []

    def add(entry):
        """A refusal this tool adds after the one being read: once; on a second run it stands in the list."""
        if entry["name"] not in present:
            out.append(entry)

    handover = "key bundle handing over to a new signing key"
    for r in refu["cases"]:
        if r["name"] in VAULT_SUITE_FIELDS:
            r["name"], r["fields"] = VAULT_SUITE_FIELDS[r["name"]]
        if r["name"] == "the state turned off after signing":
            # The key type list's first entry: header 8, signer block 94, vault id 38, the list's length 2.
            r["name"] = "a key type changed after signing"
            r["wire"] = [{"op": "set", "at": 142, "hex": "0103"}]
        if r["name"] == "a vault suite statement for another key type":
            r["verify"] = {"expect": {"key_suites": ["0x0103"]}}
        out.append(r)
        if r["name"] == "a vault suite listing key suite 0xffff":
            add({"name": "a vault suite listing a key type twice", "case": "vault suite on", "made": "signed",
                 "fields": {"key_suites": ["0x0102", "0x0102"]}, "answer": "malformed", "step": "fields"})
            add({"name": "seventeen vault key types", "case": "vault suite on", "made": "signed",
                 "fields": {"key_suites": ["0x0102", "0x0103", "0x0104", "0x0105", "0x0106"]
                            + [f"0x01{n:02x}" for n in range(0xF0, 0xFC)]},
                 "answer": "malformed", "step": "fields"})
        if r["name"] == "a bundle that lists another signing key":
            add({"name": "a bundle naming two later signing keys", "case": handover, "made": "signed",
                 "fields": {"components": cases[handover]["fields"]["components"] + [
                     {"key_suite": "0x0c01", "generation": 8, "public_key": "signing key administrator"}]},
                 "answer": "malformed", "step": "fields"})
            add({"name": "a bundle handing over to two signing keys", "case": handover, "made": "signed",
                 "fields": {"components": cases[handover]["fields"]["components"] + [
                     {"key_suite": "0x0c04", "generation": 2, "public_key": "stand-in 0x0c04"}]},
                 "answer": "malformed", "step": "fields"})
            add({"name": "a bundle handing over two generations on", "case": handover, "made": "signed",
                 "fields": {"components": [
                     e if e["public_key"] != "signing key owner second" else dict(e, generation=3)
                     for e in cases[handover]["fields"]["components"]]},
                 "answer": "malformed", "step": "fields"})
            add({"name": "a bundle naming another signature suite at its own generation", "case": "key bundle",
                 "made": "signed", "fields": {"components": cases["key bundle"]["fields"]["components"] + [
                     {"key_suite": "0x0c04", "generation": 1, "public_key": "stand-in 0x0c04"}]},
                 "answer": "malformed", "step": "fields"})
        if r["name"] == "checked against the owner's first key":
            add({"name": "signed with ECDSA after a post-quantum suite was seen", "case": "vault suite on",
                 "made": "signed", "verify": {"strongest_suite": "0x0c04"},
                 "answer": "wrong-signer", "step": "signer"})
            add({"name": "signed by the key a handover replaced", "case": "vault suite on", "made": "signed",
                 "verify": {"pinned_generation": 2}, "answer": "wrong-signer", "step": "signer"})
        if r["name"] == "a reset naming another statement":
            add({"name": "a reset naming another previous statement", "case": "reset", "made": "signed",
                 "verify": {"expect": {"previous_epoch_statement": cases["key epoch, direct"]["digest"]}},
                 "answer": "wrong-subject", "step": "subject"})
            add({"name": "a reset below the highest epoch applied", "case": "reset", "made": "signed",
                 "verify": {"after_epoch": 6}, "answer": "stale", "step": "subject"})
            add({"name": "a key epoch below the highest epoch applied", "case": "key epoch, direct",
                 "made": "signed", "verify": {"after_epoch": 5}, "answer": "stale", "step": "subject"})
            add({"name": "a second statement of an accepted epoch", "case": "key epoch after a reset",
                 "made": "signed", "verify": {"accepted_digest": cases["key epoch, direct"]["digest"]},
                 "answer": "wrong-subject", "step": "subject"})
            add({"name": "a bundle component served compressed", "case": "key bundle", "made": "signed",
                 "verify": {"served_keys": [{"key_suite": "0x0101", "public_key": "owner identity",
                                             "form": "compressed"},
                                            {"key_suite": "0x0c01", "public_key": "signing key owner"}]},
                 "answer": "wrong-subject", "step": "subject"})
            add({"name": "a bundle served with another account key", "case": "key bundle", "made": "signed",
                 "verify": {"served_keys": [{"key_suite": "0x0101", "public_key": "member identity"},
                                            {"key_suite": "0x0c01", "public_key": "signing key owner"}]},
                 "answer": "wrong-subject", "step": "subject"})
            add({"name": "a team key served compressed", "case": "key epoch, hierarchical", "made": "signed",
                 "verify": {"served_keys": [{"key_suite": "0x0101", "public_key": "team key generation 3",
                                             "form": "compressed"}]},
                 "answer": "wrong-subject", "step": "subject"})
    for r in out:
        assert set(r.get("verify", {})) <= set(VERIFY_KEYS), r["name"]
        if r["made"] == "signed":
            r["statement"] = io.hexval(signed_statement(r))
        else:
            r.pop("statement", None)
    refu["cases"] = out

    refu["wrap_decisions"] = [
        {"name": "the hybrid key type on, for a build without it", "case": "vault suite on",
         "implemented": IMPLEMENTED_TODAY, "decision": "unsupported"},
        {"name": "a key type no build has, on", "case": "vault suite, two key types on",
         "implemented": WITH_HYBRID, "decision": "unsupported"},
        {"name": "the hybrid key type on, for a build with it", "case": "vault suite on",
         "implemented": WITH_HYBRID, "decision": "wrap"},
        {"name": "every key type off but the account key", "case": "vault suite off",
         "implemented": IMPLEMENTED_TODAY, "decision": "wrap"},
        {"name": "hybrid wrap suites, for a build without them", "case": "key epoch, hybrid team key",
         "implemented": IMPLEMENTED_TODAY, "decision": "unsupported"},
        {"name": "hybrid wrap suites, for a build with them", "case": "key epoch, hybrid team key",
         "implemented": WITH_HYBRID, "decision": "wrap"},
        {"name": "a team key of a type this build does not make", "case": "key epoch, hybrid team key",
         "implemented": [x for x in WITH_HYBRID if x != "0x0102"], "decision": "unsupported"},
        {"name": "a wrap suite no build has", "case": "key epoch, the most it holds",
         "implemented": WITH_HYBRID, "decision": "unsupported"},
    ]
    if refu["description"][-len(WRAP_DECISIONS_DESCRIPTION):] != WRAP_DECISIONS_DESCRIPTION:
        refu["description"] = list(refu["description"]) + WRAP_DECISIONS_DESCRIPTION
    io.dump(target / CASES, vec)
    io.dump(target / REFUSALS, refu)
    io.repin(source, target)
    return len(vec["cases"]), len(refu["cases"]), len(refu["wrap_decisions"])


if __name__ == "__main__":
    cases, refusals, decisions = generate(io.out_dir(FIXTURE))
    print(cases, "cases,", refusals, "refusals,", decisions, "wrap decisions")
