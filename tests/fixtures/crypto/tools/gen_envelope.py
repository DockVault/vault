"""Make the private-key-envelope-v2 vectors again with the test-only reference
``tests/private_key_envelope_v2_reference.py``.

From the repository root:

    python tests/fixtures/crypto/tools/gen_envelope.py [--out DIR]

It reads the committed vector files, writes the rewritten envelope and the passphrase change again from the full
envelope, adds the refusals below where a file does not hold them yet, and writes the two files and the manifest.
Every salt, nonce, envelope key and secret is derived from its name or given in the file, so every byte is fixed:
run on its own output it gives the same bytes.
"""
import fixture_io as io
import private_key_envelope_v2_reference as ref

FIXTURE = "private-key-envelope-v2"
CASES, REFUSALS = "private-key-envelope-v2.json", "private-key-envelope-v2-refusals.json"


def parts(text: str, width: int):
    return text if len(text) <= width else [text[i:i + width] for i in range(0, len(text), width)]


def hx(data: bytes, width: int = 96):
    return parts(data.hex(), width)


def records_of(items):
    return [ref.Record(int(x["suite"], 16), x["generation"], io.hexjoin(x["secret"])) for x in items]


def record_json(r):
    return {"suite": f"0x{r.suite:04x}", "generation": r.generation, "secret": hx(r.secret)}


def outer_json(o):
    return {"type": f"0x{o.type:04x}", "value": hx(o.value)}


def generate(target):
    source = io.CRYPTO / FIXTURE
    vec, refu = io.load(source / CASES), io.load(source / REFUSALS)
    by_name = {c["name"]: c for c in vec["cases"]}
    point = ref.public_point(ref.p384_test_key("account"))

    def opened(case):
        return ref.open_envelope("".join(case["text"]) if isinstance(case["text"], list) else case["text"],
                                 case["passphrase"], registered_point=point)

    def fill(case, text):
        o = ref.open_envelope(text, case["passphrase"], registered_point=point)
        case.update({"envelope_key": o.envelope_key.hex(), "records": [record_json(r) for r in o.records],
                     "kept_outer": [outer_json(x) for x in o.kept_outer], "account_generation": o.account_generation,
                     "binary_length": len(o.binary), "text_length": len(text), "binary": hx(o.binary),
                     "text": parts(text, 96)})

    full = by_name["full"]
    full_opened = opened(full)

    # The rewrite holds the same passphrase, typed again: the same envelope key, a new slot at a higher cost.
    rewritten = by_name["rewritten"]
    rewritten["purpose"] = [
        "The full envelope rewritten by a writer that holds its passphrase (the same one, typed again) after a",
        "second hybrid key was gained: the same envelope key, a new passphrase slot with a fresh salt at a higher",
        "cost, every other outer record and every key record kept byte for byte, the new record added in order.",
    ]
    rewritten["passphrase"] = full["passphrase"]
    text = ref.rewrite(full_opened, passphrase=rewritten["passphrase"], kdf_suite=0x0511,
                       iterations=rewritten["iterations"], salt=io.hexjoin(rewritten["salt"]),
                       slot_nonce=io.hexjoin(rewritten["slot_nonce"]),
                       body_nonce=io.hexjoin(rewritten["body_nonce"]), add=records_of(rewritten["added"]))
    fill(rewritten, text)

    # The passphrase change: a new envelope key, no PRF slot and no outer record of another type.
    changed = {
        "name": "passphrase-changed",
        "purpose": [
            "The full envelope after the person changed their passphrase and gained a second hybrid key: a new",
            "envelope key, a new passphrase slot under the new passphrase, the two PRF slots and the outer record",
            "of an unknown type dropped (each may hold the earlier envelope key), every key record kept byte for",
            "byte and the new record added in order.",
        ],
        "made": "change-passphrase",
        "base": "full",
        "salt": ref.fixed("passphrase-changed salt", 32).hex(),
        "slot_nonce": ref.fixed("passphrase-changed slot nonce", 12).hex(),
        "body_nonce": ref.fixed("passphrase-changed body nonce", 12).hex(),
        "added": [record_json(ref.Record(0x0102, 2, ref.fixed("passphrase-changed hybrid seed", 32)))],
        "passphrase": "DOCKVAULT-PUBLIC-TEST-ONLY-PASSPHRASE changed",
        "account_key": "account",
        "kdf_suite": "0x0511",
        "iterations": 650000,
        "new_envelope_key": ref.fixed("passphrase-changed envelope key", 32).hex(),
    }
    text = ref.change_passphrase(full_opened, new_passphrase=changed["passphrase"], kdf_suite=0x0511,
                                 iterations=changed["iterations"], salt=io.hexjoin(changed["salt"]),
                                 slot_nonce=io.hexjoin(changed["slot_nonce"]),
                                 body_nonce=io.hexjoin(changed["body_nonce"]),
                                 envelope_key=io.hexjoin(changed["new_envelope_key"]),
                                 add=records_of(changed["added"]))
    fill(changed, text)
    del changed["new_envelope_key"]
    io.place(vec["cases"], changed, after="rewritten-keeping-the-slot")

    # The refusals: the body of the changed envelope sealed again under the earlier envelope key, with a record
    # of the forger's choosing; and NaN where the version stands, which a browser's JSON.parse refuses.
    changed_records = records_of(changed["records"])
    forged = sorted(changed_records + [ref.Record(0x0103, 1, ref.fixed("a record the forger chose", 32))],
                    key=lambda r: r.order)
    io.place(refu["cases"], {
        "name": "a body sealed under the envelope key from before the passphrase change",
        "purpose": [
            "Whoever kept the envelope key the earlier passphrase unlocked seals a body with a record of their",
            "choosing behind the new passphrase slot. The change drew a new envelope key, so it does not open.",
        ],
        "base": "passphrase-changed",
        "edit": [{"op": "reseal_body", "plaintext": hx(ref.encode_records(forged), 80),
                  "envelope_key": full_opened.envelope_key.hex()}],
        "build": "reference", "registered_key": "account",
        "expect": {"answer": ref.ENVELOPE_INVALID, "step": ref.STEP_BODY}, "derives": True,
    })
    for name, constant in (("NaN where the version stands", "NaN"),
                           ("Infinity where the version stands", "Infinity")):
        io.place(refu["cases"], {
            "name": name,
            "purpose": [(f"Not JSON to a browser's JSON.parse, so not JSON to this reader either: {constant} is "
                         "no number.")],
            "base": "minimal",
            "edit": [{"op": "text", "value": '{"v":%s,"env":"RFZQSw=="}' % constant}],
            "build": "reference", "registered_key": "account",
            "expect": {"answer": ref.ENVELOPE_INVALID, "step": ref.STEP_JSON}, "derives": False,
        })
    io.place(refu["kit_cases"], {
        "name": "NaN where the kit's version stands",
        "purpose": ["A browser's JSON.parse refuses NaN, and so does this reader."],
        "base": "kit",
        "edit": [{"op": "text", "value": '{"type":"%s","version":NaN}' % ref.KIT_TYPE}],
        "passphrase": "DOCKVAULT-PUBLIC-TEST-ONLY-RECOVERY-PASSPHRASE",
        "expect": {"answer": ref.RECOVERY_KIT_INVALID, "step": ref.KIT_STEP_JSON},
    })
    vec["description"] = [
        "Envelopes of version 2 made by the test-only reference: written, rewritten with and without the",
        "passphrase, changed to a new passphrase, and restored from a recovery kit of version 2. Every salt,",
        "nonce, envelope key and secret is derived from its name, and every key from its name; nothing here",
        "is secret.",
    ]
    io.dump(target / CASES, vec)
    io.dump(target / REFUSALS, refu)
    io.repin(source, target)
    return len(vec["cases"]), len(refu["cases"]), len(refu["kit_cases"])


if __name__ == "__main__":
    cases, refusals, kit = generate(io.out_dir(FIXTURE))
    print(cases, "cases,", refusals, "refusals,", kit, "kit refusals")
