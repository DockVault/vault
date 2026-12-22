"""Make the call-v1 vectors again with the test-only references ``tests/call_keys_reference.py`` and
``tests/call_frames_reference.py``.

From the repository root:

    python tests/fixtures/crypto/tools/gen_call.py [--out DIR]

Every value is fixed: seeds and random values are derived from names. The library's encapsulation takes no randomness
from its caller, so the KEM output of each half is read from the committed file. It is what the page's KEM makes of the
80 bytes of randomness that stand beside it, and ``tests/test_call_vectors.py`` makes it again from them. All other
bytes are made here.
"""
import base64
import hashlib

import fixture_io as io  # first: it lets the references in tests/ be found
import call_frames_reference as frames
import call_keys_reference as keys
import hybrid_wrap_v3_reference as hybrid
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FIXTURE = "call-v1"
VECTORS = "call-v1.json"
CALL = "3f2b8c1e-5d47-4a90-8e6b-0c9d1a2b3c4d"
TABS = ("ada", "ben", "cam")

DESCRIPTION = [
    "The keys and the frames of a call. Ada, Ben and Cam each have a tab with a key pair from a seed; the name of a",
    "tab is SHA-384 of its public key in base64url. pairs: the first tab's half, the second one's, and the secret of",
    "the two; a half is the output of the hybrid KEM, then 32 random bytes sealed under HPKE's key and nonce. In a",
    "direct pair each half is also sealed for the certificate of its side, as a session text writes its fingerprint.",
    "secrets: the secret of a call through a media server, sealed by the keeper for one other tab. check: one round,",
    "with what each tab promises and shows, and the number its person reads aloud. frames: frames of sound and picture",
    "as sent. refused: frames sealed under the right key that a reader does not play.",
]


def named(name: str, length: int) -> bytes:
    return hashlib.shake_256(b"dockvault test-only call-v1 " + name.encode("ascii")).digest(length)


def seal_with(key, info: bytes, value: bytes, kem_output: bytes) -> bytes:
    """What a writer seals whose KEM gave this output: RFC 9180, base mode, the first message."""
    made = hybrid.key_schedule(hybrid.decapsulate(key, kem_output)["shared_secret"], info)
    return kem_output + AESGCM(made["key"]).encrypt(made["base_nonce"], value, None)


def pair_case(tabs, name, kind, first, second, first_number, second_number, kem_outputs) -> dict:
    a, b = tabs[first], tabs[second]
    one, two = named(f"{name} first value", 32), named(f"{name} second value", 32)
    before = context = keys.about(kind, CALL, a.name, b.name, first_number, a.certificate(kind))
    first_info = keys.half_info(context)
    first_half = seal_with(b.key, first_info, one, kem_outputs[0])
    context = keys.about_both(context, second_number, first_half, b.certificate(kind))
    second_info = keys.half_info(context)
    second_half = seal_with(a.key, second_info, two, kem_outputs[1])
    # The library opens what was sealed here.
    assert (keys.open_half(b.key, before, first_half), keys.open_half(a.key, context, second_half)) == (one, two)

    def half(tab, number, which, value, info, sealed):
        certificate = tabs[tab].certificate(kind)
        return {"by": tab, "number": number, **({"certificate": certificate} if certificate else {}),
                "value_hex": value.hex(),
                "kem_randomness_hex": io.hexval(named(f"{name} {which} randomness", 80)), "info_hex": io.hexval(info),
                "kem_output_hex": io.hexval(sealed[:hybrid.ENC_BYTES]),
                "sealed_hex": io.hexval(sealed[hybrid.ENC_BYTES:])}

    return {"name": name, "kind": kind,
            "first": half(first, first_number, "first", one, first_info, first_half),
            "second": half(second, second_number, "second", two, second_info, second_half),
            "secret_hex": keys.pair_secret(one, two, context, first_half, second_half).hex()}


def secret_case(tabs, pair, number, members, keeper, receiver) -> dict:
    listed = keys.list_hash(members, tabs[keeper].name)
    secret, nonce = named(f"secret {number}", 32), named(f"nonce {number}", 12)
    key = keys.wrap_key(bytes.fromhex(pair["secret_hex"]), CALL, number, listed, tabs[keeper].name, tabs[receiver].name)
    return {"name": f"number {number}", "number": number, "people": members, "keeper": keeper, "receiver": receiver,
            "pair": pair["name"], "list_sha384_hex": io.hexval(listed), "secret_hex": secret.hex(),
            "nonce_hex": nonce.hex(), "wrap_key_hex": key.hex(), "sealed": keys.seal_secret(key, secret, nonce),
            "mark": keys.mark(secret, CALL, number, listed)}


def check_case(tabs, number, members) -> dict:
    listed = keys.people_hash(members)
    values = {tab: named(f"check {number} {tab}", 32) for tab in TABS}
    return {"round": number, "people": members, "people_sha384_hex": io.hexval(listed),
            "tabs": [{"tab": tab, "value": keys.url(values[tab]),
                      "promise": keys.promise(CALL, number, tabs[tab].name, listed, values[tab]),
                      "code": keys.code(CALL, number, listed, {tabs[one].name: values[one] for one in TABS},
                                        tabs[tab].name)} for tab in TABS]}


def frame_cases(tabs, pair, secret) -> tuple:
    direct = frames.Sender(frames.direct_base(bytes.fromhex(pair["secret_hex"]), tabs["ada"].name, tabs["ben"].name))
    through = frames.Sender(frames.server_base(bytes.fromhex(secret["secret_hex"]), CALL, secret["number"],
                                               io.hexjoin(secret["list_sha384_hex"]), tabs["ada"].name),
                            secret["number"])
    whole = frames.WHOLE_PICTURE + b"a whole picture"
    later = frames.LATER_PICTURE + b"a later picture"
    cases, bad = [], []

    def add(name, sender, source, counter, frame):
        cases.append({"name": name, "kind": "direct" if sender is direct else "server", "source": source,
                      "counter": counter, "frame_hex": io.hexval(frame),
                      "sealed_hex": io.hexval(sender.seal(source, counter, frame))})

    for sender, kind in ((direct, "direct"), (through, "server")):
        add(f"{kind}, sound", sender, frames.MICROPHONE, 0, named("sound", 80))
        add(f"{kind}, a whole picture", sender, frames.CAMERA, 0, whole)
        add(f"{kind}, a later picture", sender, frames.CAMERA, 1, later)
        add(f"{kind}, a shared screen", sender, frames.SCREEN, 300, whole)
    for length in (3, 168, 170, 171, 341, 681, 1361):
        add(f"sound of {length} bytes", direct, frames.MICROPHONE, length, named("sound", length))

    def refuse(name, counter, plain, why):
        bad.append({"name": name, "counter": counter, "why": why,
                    "sealed_hex": io.hexval(direct.seal_as_it_is(frames.MICROPHONE, counter, plain))})

    sound = named("sound", 80)
    full = frames.filled(sound)
    refuse("a length past the end", 1, b"\0\xab" + full[2:], "length")
    refuse("a length of nothing", 2, b"\0\0" + bytes(170), "length")
    refuse("a length alone", 3, b"\0\x50", "length")
    refuse("no length", 4, b"", "length")
    refuse("filling that is not zero", 5, full[:-1] + b"\1", "length")
    refuse("filling that is not zero at its start", 6, full[:82] + b"\1" + full[83:], "length")
    return cases, bad


def document(committed) -> dict:
    tabs = {tab: keys.Tab.new(CALL, named(f"{tab} seed", 32)) for tab in TABS}
    outputs = {pair["name"]: [io.hexjoin(pair[side]["kem_output_hex"]) for side in ("first", "second")]
               for pair in committed["pairs"]}
    pairs = [pair_case(tabs, "ada and ben, direct", "direct", "ada", "ben", 7, 3, outputs["ada and ben, direct"]),
             pair_case(tabs, "ben and ada, server", "server", "ben", "ada", 4, 8, outputs["ben and ada, server"])]
    members = [{"person": f"00000000-0000-4000-8000-00000000000{i}", "name": tabs[tab].name}
               for i, tab in enumerate(TABS)]
    tiles = ("Ada", "Ben Παπάς", "Cam \U0001f642")
    shown = [{**one, "shown": tile} for one, tile in zip(members, tiles, strict=True)]
    secret = secret_case(tabs, pairs[1], 5, members, "ada", "ben")
    good, bad = frame_cases(tabs, pairs[0], secret)
    return {
        "schema": "dockvault-crypto-vector-v1",
        "test_only": True,
        "notice": "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT",
        "format": "call keys and frames v1",
        "fixture_id": "call-v1",
        "description": DESCRIPTION,
        "call": CALL,
        "tabs": [{"tab": tab, "seed_hex": named(f"{tab} seed", 32).hex(), "name": tabs[tab].name,
                  "public_key_hex": io.hexval(base64.b64decode(tabs[tab].public_key))} for tab in TABS],
        "pairs": pairs,
        "secrets": [secret],
        "check": check_case(tabs, 2, shown),
        "frames": good,
        "refused": bad,
    }


def generate(target):
    doc = document(io.load(io.CRYPTO / FIXTURE / VECTORS))
    io.dump(target / VECTORS, doc)
    io.repin(io.CRYPTO / FIXTURE, target)
    return doc


if __name__ == "__main__":
    made = generate(io.out_dir(FIXTURE))
    print(len(made["pairs"]), "pairs,", len(made["frames"]), "frames,", len(made["refused"]), "refused")
