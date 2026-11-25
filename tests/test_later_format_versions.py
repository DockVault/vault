"""A format from a later version is "update", never "damaged", whatever its length.

A reader that judges a payload by its length, its reserved bytes or its set of members before its
version calls a payload a newer build wrote malformed -- and the page turns malformed into "ask an
owner to share the vault again" or "restore it from a recovery key file". The next version of the
key wraps is far longer than 68 bytes and puts a suite identifier where version 2 keeps two zero
bytes, so it would meet exactly that. These run the shipped module under Node against crafted
payloads of a later version at many lengths, each beside a control that must still be refused as
malformed, so a reader that answered "unsupported" to everything could not pass.

The rule is in ``docs/design/vault-client-crypto-errors-v1.md``, the amendment of 2026-11-25.
"""

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parent.parent
CRYPTO_JS = ROOT / "static" / "js" / "ecc_crypto.js"

VAULT = "11111111-2222-4333-8444-555555555555"
MEMBER = "66666666-7777-4888-8999-aaaaaaaaaaaa"

# Lengths around every boundary a reader has used to judge a payload: the 8-byte header, the legacy
# wrap's 40 bytes, the v2 wrap's 68, the team key's 36..8192 and its base64 ceiling, the link token's
# 134-byte floor, content's 28-byte header and 56-byte floor, and the sizes the next version's wraps
# are expected to take (1,721 and 1,733 bytes).
WRAP_LENGTHS = (8, 9, 39, 41, 52, 67, 68, 69, 200, 1721, 1733, 4096)
# What follows the version byte: a version-2 purpose with zero reserved bytes, a suite identifier in
# the reserved bytes, and a purpose version 2 never defined with every reserved bit set.
TAILS = ((0x01, b"\x00\x00"), (0x02, b"\x00\x51"), (0x09, b"\xff\xff"))
LATER_VERSIONS = (0x03, 0x7F, 0xFF)


def _blob(length: int, version: int = 0x03, purpose: int = 0x01, tail: bytes = b"\x00\x51",
          magic: bytes = b"DVZ2") -> bytes:
    head = (magic + bytes([version, purpose]) + tail)[:length]
    return head + bytes((0x5A + 7 * i) & 0xFF for i in range(length - len(head)))


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _later_payloads(lengths) -> dict:
    return {f"v{v:02x}-p{p:02x}-s{s.hex()}-n{n}": _b64(_blob(n, v, p, s))
            for n in lengths for v in LATER_VERSIONS for p, s in TAILS}


def _node(script: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser module must not be skipped into passing"
    harness = f"""
const {{ webcrypto }} = require('crypto');
global.window = {{ crypto: webcrypto }};
global.btoa = s => Buffer.from(s, 'binary').toString('base64');
global.atob = s => Buffer.from(s, 'base64').toString('binary');
const ECCCryptoLibrary = require({json.dumps(str(CRYPTO_JS))});
const out = console.log.bind(console);
console.error = () => {{}};
// The code AND the guard that raised it. The code alone cannot tell the new guard from an old check
// that happens to answer the same way.
const codeOp = async fn => {{
  try {{ await fn(); return 'ok'; }}
  catch (e) {{ return e && e.code ? e.code + ' @ ' + e.operation : 'UNCODED ' + (e && e.message); }}
}};
const each = async (payloads, fn) => {{
  const res = {{}};
  for (const [name, b64] of Object.entries(payloads)) res[name] = await codeOp(() => fn(b64));
  return res;
}};
(async () => {{
  const lib = new ECCCryptoLibrary();
  const kp = await lib.generateKeypair();
  const eph = Buffer.from(await webcrypto.subtle.exportKey('raw',
      (await webcrypto.subtle.generateKey({{ name: 'ECDH', namedCurve: 'P-384' }}, true, ['deriveBits'])).publicKey))
      .toString('base64');
  const dek = await lib.generateVaultDEK();
  const proofPem = await lib.exportPublicKeyPEM(kp.publicKey);
{script}
}})().catch(e => {{ process.stderr.write('HARNESS ' + e.stack); process.exit(1); }});
"""
    # On standard input: the payloads make the script longer than a Windows command line may be.
    proc = subprocess.run([node, "-"], input=harness, capture_output=True, text=True,
                          encoding="utf-8", timeout=300, cwd=str(ROOT))
    assert proc.returncode == 0, proc.stderr
    return json.loads([ln for ln in proc.stdout.splitlines() if ln.startswith("{")][-1])


def _only(results: dict, expected: str) -> None:
    wrong = {k: v for k, v in results.items() if v != expected}
    assert not wrong, f"expected {expected!r} for every case; these differ: {wrong}"


# ---------------------------------------------------------------------------------------------
# Data-key wraps: dispatched on length, which is what used to judge a later version
# ---------------------------------------------------------------------------------------------


def test_a_later_data_key_wrap_is_unsupported_at_every_length_but_the_legacy_one() -> None:
    lengths = tuple(n for n in WRAP_LENGTHS if n != 40)
    out = _node("""
  const P = %s;
  const ctx = { vaultId: '%s', recipientUserId: '%s', dekEpoch: 1 };
  out(JSON.stringify({
    direct: await each(P, b => lib.unwrapVaultDEK(b, eph, kp.privateKey, ctx)),
    team:   await each(P, b => lib.unwrapVaultDEK(b, eph, kp.privateKey,
                                                  { vaultId: '%s', dekEpoch: 1, teamMode: true })),
  }));
""" % (json.dumps(_later_payloads(lengths)), VAULT, MEMBER, VAULT))
    for reader in ("direct", "team"):
        at68 = {k: v for k, v in out[reader].items() if k.endswith("-n68")}
        other = {k: v for k, v in out[reader].items() if not k.endswith("-n68")}
        # At 68 bytes the version-2 path sees it first, and its own version check answers.
        _only(at68, "WRAP_UNSUPPORTED @ unwrapVaultDEK.v2.version")
        # At every other length it is the length-independent check, before "neither format".
        _only(other, "WRAP_UNSUPPORTED @ unwrapVaultDEK.newer")


def test_the_same_lengths_without_a_later_version_stay_malformed() -> None:
    """The control. A reader answering "unsupported" to every unreadable wrap would pass the test
    above; it must not pass this one."""
    lengths = tuple(n for n in WRAP_LENGTHS if n != 40)
    payloads = {}
    for n in lengths:
        payloads[f"v2-n{n}"] = _b64(_blob(n, 0x02, 0x01, b"\x00\x51"))
        payloads[f"v1-n{n}"] = _b64(_blob(n, 0x01, 0x01, b"\x00\x00"))
        payloads[f"v0-n{n}"] = _b64(_blob(n, 0x00, 0x01, b"\x00\x00"))
        payloads[f"nomagic-n{n}"] = _b64(_blob(n, 0x03, 0x01, b"\x00\x51", magic=b"DVZ3"))
    payloads["short-header"] = _b64(b"DVZ2\x03\x01\x00")      # seven bytes: not a family member
    out = _node("""
  const ctx = { vaultId: '%s', recipientUserId: '%s', dekEpoch: 1 };
  out(JSON.stringify(await each(%s, b => lib.unwrapVaultDEK(b, eph, kp.privateKey, ctx))));
""" % (VAULT, MEMBER, json.dumps(payloads)))
    assert all(v.startswith("WRAP_INVALID @ ") for v in out.values()), out


def test_forty_bytes_stay_the_legacy_readers_whatever_they_begin_with() -> None:
    """A legacy wrap is random bytes and may begin with the magic, and no server-side re-wrap exists:
    committing one to the wrong answer would cost a member their access for good. So a 40-byte wrap
    that spells a later header still reaches the legacy reader -- which fails it as an
    authentication failure, not as a format from the future -- and an untouched one still opens."""
    out = _node("""
  const legacy = await lib.wrapVaultDEK(dek, kp.publicKey);
  const raw = Buffer.from(legacy.wrappedDEK, 'base64');
  const spelled = Buffer.from(raw); Buffer.from('DVZ2\\x03\\x01\\x00\\x51', 'binary').copy(spelled, 0);
  const back = await lib.unwrapVaultDEK(legacy.wrappedDEK, legacy.ephemeralPublicKey, kp.privateKey);
  const same = Buffer.from(await webcrypto.subtle.exportKey('raw', back))
      .equals(Buffer.from(await webcrypto.subtle.exportKey('raw', dek)));
  out(JSON.stringify({
    length: raw.length,
    untouched: same,
    spelled: await codeOp(() => lib.unwrapVaultDEK(spelled.toString('base64'),
                                                   legacy.ephemeralPublicKey, kp.privateKey)),
  }));
""")
    assert out["length"] == 40
    assert out["untouched"] is True
    assert out["spelled"].startswith("WRAP_FAILED @ "), out


# ---------------------------------------------------------------------------------------------
# The team private key: magic-only discrimination and a ceiling applied before decoding
# ---------------------------------------------------------------------------------------------

TEAM_LENGTHS = (8, 20, 35, 36, 68, 1900, 8192, 8193, 12000)
# Above this the base64 is refused before it is decoded (4 * ceil(8192 / 3) characters).
TEAM_DECODED_CEILING = 8193


def test_a_later_team_key_wrap_is_unsupported_at_every_length() -> None:
    out = _node("""
  const P = %s;
  const ctx = { vaultId: '%s', recipientUserId: '%s' };
  out(JSON.stringify({
    plain: await each(P, b => lib.unwrapPrivateKeyFromWrapped(b, eph, kp.privateKey, false, ctx)),
    checked: await each(P, b => lib.unwrapTeamPrivateKeyWithCheck(b, eph, kp.privateKey, ctx, 'pem')),
  }));
""" % (json.dumps(_later_payloads(TEAM_LENGTHS)), VAULT, MEMBER))
    for reader in ("plain", "checked"):
        decoded = {k: v for k, v in out[reader].items()
                   if int(k.rsplit("-n", 1)[1]) <= TEAM_DECODED_CEILING}
        undecoded = {k: v for k, v in out[reader].items()
                     if int(k.rsplit("-n", 1)[1]) > TEAM_DECODED_CEILING}
        assert decoded and undecoded, "both sides of the ceiling must be exercised"
        _only(decoded, "WRAP_UNSUPPORTED @ unwrapPrivateKeyFromWrapped.v2.version")
        # Recognised from the first bytes alone; the payload itself is never decoded.
        _only(undecoded, "WRAP_UNSUPPORTED @ unwrapPrivateKeyFromWrapped.newer")


def test_the_team_key_ceiling_still_refuses_what_is_not_a_later_version() -> None:
    oversized_v2 = _b64(_blob(12000, 0x02, 0x03, b"\x00\x00"))
    out = _node("""
  const ctx = { vaultId: '%s', recipientUserId: '%s' };
  const call = b => codeOp(() => lib.unwrapPrivateKeyFromWrapped(b, eph, kp.privateKey, false, ctx));
  out(JSON.stringify({
    oversized_v2: await call(%s),
    // A prefix that does not decode is not a later version either.
    oversized_garbage: await call('!!!!!!!!!!!!' + %s),
    below_floor_v2: await call(%s),
    reserved_set_v2: await call(%s),
    version_one: await call(%s),
  }));
""" % (VAULT, MEMBER, json.dumps(oversized_v2), json.dumps(oversized_v2),
        json.dumps(_b64(_blob(35, 0x02, 0x03, b"\x00\x00"))),
        json.dumps(_b64(_blob(200, 0x02, 0x03, b"\x00\x01"))),
        json.dumps(_b64(_blob(200, 0x01, 0x03, b"\x00\x00")))))
    assert out == {
        "oversized_v2": "WRAP_INVALID @ unwrapPrivateKeyFromWrapped.size",
        "oversized_garbage": "WRAP_INVALID @ unwrapPrivateKeyFromWrapped.size",
        "below_floor_v2": "WRAP_INVALID @ unwrapTeamPriv.v2.length",
        "reserved_set_v2": "WRAP_INVALID @ unwrapPrivateKeyFromWrapped.v2",
        "version_one": "WRAP_INVALID @ unwrapPrivateKeyFromWrapped.v2",
    }


# ---------------------------------------------------------------------------------------------
# The name-index key, the link-token copy and the sealed proof key
# ---------------------------------------------------------------------------------------------


def test_a_later_name_index_key_link_token_or_key_check_is_unsupported_at_every_length() -> None:
    index = _later_payloads((8, 67, 68, 69, 1721))
    link = _later_payloads((8, 133, 134, 2000))
    proof = _later_payloads((8, 35, 36, 2000, 8193, 9000))
    out = _node("""
  out(JSON.stringify({
    index: await each(%s, b => lib.unwrapNameIndexKeyV2(b, eph, kp.privateKey,
                                                       { vaultId: '%s', recipientUserId: '%s' })),
    link:  await each(%s, b => lib.unwrapLinkTokenV2(b, kp.privateKey,
                                                    { linkId: '%s', ownerId: '%s' })),
    proof: await each(%s, b => lib.openKeyProofKey(b, proofPem, dek, '%s', 1)),
  }));
""" % (json.dumps(index), VAULT, MEMBER, json.dumps(link), VAULT, MEMBER,
        json.dumps(proof), VAULT))
    _only(out["index"], "WRAP_UNSUPPORTED @ unwrapNameIndexKey.newer")
    _only(out["link"], "WRAP_UNSUPPORTED @ unwrapLinkToken.newer")
    _only(out["proof"], "WRAP_UNSUPPORTED @ openKeyProofKey.newer")


def test_their_version_two_rules_still_refuse_a_malformed_payload() -> None:
    def v2(n, purpose, tail=b"\x00\x00", version=0x02):
        return json.dumps(_b64(_blob(n, version, purpose, tail)))

    out = _node("""
  const ictx = { vaultId: '%s', recipientUserId: '%s' };
  const lctx = { linkId: '%s', ownerId: '%s' };
  const index = b => codeOp(() => lib.unwrapNameIndexKeyV2(b, eph, kp.privateKey, ictx));
  const link = b => codeOp(() => lib.unwrapLinkTokenV2(b, kp.privateKey, lctx));
  const proof = b => codeOp(() => lib.openKeyProofKey(b, proofPem, dek, '%s', 1));
  out(JSON.stringify({
    index_short: await index(%s), index_reserved: await index(%s), index_v1: await index(%s),
    link_short: await link(%s), link_reserved: await link(%s), link_v1: await link(%s),
    proof_short: await proof(%s), proof_long: await proof(%s), proof_v1: await proof(%s),
  }));
""" % (VAULT, MEMBER, VAULT, MEMBER, VAULT,
        v2(67, 0x05), v2(68, 0x05, b"\x00\x51"), v2(68, 0x05, version=0x01),
        v2(133, 0x06), v2(200, 0x06, b"\x00\x51"), v2(200, 0x06, version=0x01),
        v2(35, 0x07), v2(9000, 0x07), v2(200, 0x07, version=0x01)))
    assert out == {
        "index_short": "WRAP_INVALID @ unwrapNameIndexKey.length",
        "index_reserved": "WRAP_INVALID @ unwrapNameIndexKey.reserved",
        "index_v1": "WRAP_INVALID @ unwrapNameIndexKey.version",
        "link_short": "WRAP_INVALID @ unwrapLinkToken.length",
        "link_reserved": "WRAP_INVALID @ unwrapLinkToken.reserved",
        "link_v1": "WRAP_INVALID @ unwrapLinkToken.version",
        "proof_short": "WRAP_INVALID @ openKeyProofKey.length",
        "proof_long": "WRAP_INVALID @ openKeyProofKey.length",
        "proof_v1": "WRAP_INVALID @ openKeyProofKey.header",
    }


# ---------------------------------------------------------------------------------------------
# The header inspector every dispatcher shares
# ---------------------------------------------------------------------------------------------


def test_the_inspector_reads_the_version_before_version_twos_rules() -> None:
    later = {f"v{v:02x}-p{p:02x}-s{s.hex()}": list(_blob(8, v, p, s))
             for v in LATER_VERSIONS for p, s in TAILS + ((0x00, b"\x00\x00"),)}
    controls = {
        "v2-reserved": list(_blob(8, 0x02, 0x01, b"\x00\x51")),
        "v2-purpose": list(_blob(8, 0x02, 0x09, b"\x00\x00")),
        "v1": list(_blob(8, 0x01, 0x01, b"\x00\x00")),
        "v2-good": list(_blob(8, 0x02, 0x04, b"\x00\x00")),
        "seven-bytes": list(_blob(7, 0x03, 0x01, b"\x00\x51")),
        "no-magic": list(_blob(8, 0x03, 0x01, b"\x00\x51", magic=b"DVZ3")),
    }
    out = _node("""
  const ask = o => Object.fromEntries(Object.entries(o).map(
      ([k, v]) => [k, lib._inspectV2Header(Uint8Array.from(v))]));
  out(JSON.stringify({ later: ask(%s), controls: ask(%s) }));
""" % (json.dumps(later), json.dumps(controls)))
    _only(out["later"], "UNSUPPORTED")
    assert out["controls"] == {
        "v2-reserved": "INVALID", "v2-purpose": "INVALID", "v1": "INVALID",
        "v2-good": "UNSUPPORTED", "seven-bytes": None, "no-magic": None,
    }

