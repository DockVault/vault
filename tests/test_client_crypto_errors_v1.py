"""The client crypto failure contract: stable codes, and diagnostics that keep their mouth shut.

Frozen by ``docs/design/vault-client-crypto-errors-v1.md``. These run offline against the REAL
shipped module under Node's Web Crypto, so what is proven is the file the browser is served.

The property that matters most here is not that a failure is reported -- it always was -- but that
it is reported as the RIGHT KIND of failure. Before this contract, an envelope written by a newer
build and a genuinely damaged one produced the same sentence, and that sentence told the user to
re-register their key: an action the server refuses while a keypair exists, and which would orphan
every wrapped vault key if it did not.
"""

import json
from pathlib import Path
import re
import subprocess

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parent.parent
CRYPTO_JS = ROOT / "static" / "js" / "ecc_crypto.js"
APP_JS = ROOT / "static" / "js" / "app.js"


def _node(script: str, *, window: str = "{ crypto: webcrypto }", extra: str = "") -> dict:
    """Run the shipped module under Node and return its JSON result.

    ``window`` is a JS expression, so a test can hand the module a realistic browser global or a
    deliberately broken one -- which is the only way to reach the unavailable-crypto code.
    """
    harness = f"""
const {{ webcrypto }} = require('crypto');
global.window = {window};
{extra}
global.btoa = s => Buffer.from(s, 'binary').toString('base64');
global.atob = s => Buffer.from(s, 'base64').toString('binary');
const ECCCryptoLibrary = require({json.dumps(str(CRYPTO_JS))});
const LegacyWriters = require({json.dumps(str(ROOT / "tests" / "js" / "legacy_writers.js"))});
const out = console.log.bind(console);
// Capture rather than silence. Both existing harnesses replace console with a stub, and a
// diagnostics test that reused one would pass without ever looking at what was written.
const CONSOLE = [];
const CONSOLE_ARGS = [];
console.error = (...a) => {{
  CONSOLE_ARGS.push(a.length);
  CONSOLE.push(a.map(x => (x instanceof Error ? x.stack : String(x))).join(' '));
}};
console.warn = console.error;
const codeOf = async fn => {{
  try {{ await fn(); return null; }} catch (e) {{ return e && e.code ? e.code : 'UNCODED'; }}
}};
(async () => {{
  const lib = new ECCCryptoLibrary();
{script}
}})().catch(e => {{ process.stderr.write('HARNESS ' + e.stack); process.exit(1); }});
"""
    proc = subprocess.run(
        ["node", "-e", harness], capture_output=True, text=True, timeout=300, cwd=str(ROOT)
    )
    assert proc.returncode == 0, proc.stderr
    line = [ln for ln in proc.stdout.splitlines() if ln.startswith("{")][-1]
    return json.loads(line)


_V1 = {
    "v": 1, "kdf": "PBKDF2-SHA256", "cipher": "AES-256-GCM", "iter": 600000,
    "salt": "A" * 43 + "=", "iv": "AAAAAAAAAAAAAAAA", "ct": "A" * 44,
}


def _v1(**over):
    return json.dumps({**_V1, **over})


# ---------------------------------------------------------------------------------------------
# Every code is reachable, and each means what the contract says
# ---------------------------------------------------------------------------------------------


def test_each_code_is_reachable_and_distinct() -> None:
    """The whole point is telling failures apart, so every code must be separately provokable."""
    out = _node("""
  const kit = o => JSON.stringify(o);
  out(JSON.stringify({
    envelope_not_json:   await codeOf(() => lib.parsePrivateEnvelope('{{{')),
    envelope_not_object: await codeOf(() => lib.parsePrivateEnvelope('[]')),
    unknown_version:     await codeOf(() => lib.parsePrivateEnvelope(%s)),
    unknown_kdf:         await codeOf(() => lib.parsePrivateEnvelope(%s)),
    unknown_cipher:      await codeOf(() => lib.parsePrivateEnvelope(%s)),
    iter_ceiling:        await codeOf(() => lib.parsePrivateEnvelope(%s)),
    iter_not_integer:    await codeOf(() => lib.parsePrivateEnvelope(%s)),
    key_unusable:        await codeOf(() => lib.importPrivateKeyPEM(
                            '-----BEGIN PRIVATE KEY-----\\nZm9v\\n-----END PRIVATE KEY-----')),
    kit_wrong_marker:    await codeOf(() => lib.parseRecoveryKitFile(kit({type:'nope', version:1}))),
    kit_newer_version:   await codeOf(() => lib.parseRecoveryKitFile(
                            kit({type:'dockvault-zk-recovery-key', version:99}))),
    invalid_input:       await codeOf(() => lib.encryptName('n', null, 'v', 'name', 1, null)),
  }));
""" % (_v1(v=99), _v1(kdf="scrypt"), _v1(cipher="AES-128-GCM"),
        _v1(iter=10_000_001), _v1(iter=1.5)))

    assert out == {
        "envelope_not_json": "ENVELOPE_INVALID",
        "envelope_not_object": "ENVELOPE_INVALID",
        # Well formed, simply not implemented here. Reporting these as damage is what produced
        # the "re-register your key" advice the server refuses to honour.
        "unknown_version": "ENVELOPE_UNSUPPORTED",
        "unknown_kdf": "ENVELOPE_UNSUPPORTED",
        "unknown_cipher": "ENVELOPE_UNSUPPORTED",
        # A ceiling breach is a policy refusal; a non-integer is a malformed envelope. One `if`
        # used to cover both, and only one of them is about work.
        "iter_ceiling": "WORK_FACTOR_REJECTED",
        "iter_not_integer": "ENVELOPE_INVALID",
        "key_unusable": "KEY_UNUSABLE",
        "kit_wrong_marker": "RECOVERY_KIT_INVALID",
        "kit_newer_version": "RECOVERY_KIT_UNSUPPORTED",
        "invalid_input": "INVALID_INPUT",
    }


def test_a_wrong_passphrase_and_a_tampered_ciphertext_are_one_outcome() -> None:
    """AES-GCM cannot tell them apart, so the contract must not pretend to."""
    out = _node("""
  const pem = (await lib.generateKeypair()).privateKey;
  const env = await lib.encryptPrivateKey(await lib.exportPrivateKeyPEM(pem), 'right-passphrase');
  const blob = JSON.stringify(env);
  const tampered = JSON.parse(blob);
  const b = Buffer.from(tampered.encrypted, 'base64');
  b[0] ^= 0xff;
  tampered.encrypted = b.toString('base64');
  out(JSON.stringify({
    wrong_passphrase: await codeOf(() => lib.decryptPrivateEnvelope(blob, 'WRONG')),
    tampered:         await codeOf(() => lib.decryptPrivateEnvelope(JSON.stringify(tampered), 'right-passphrase')),
  }));
""")
    assert out["wrong_passphrase"] == "AUTH_FAILED"
    assert out["tampered"] == "AUTH_FAILED"


def test_content_decryption_never_reports_as_a_passphrase_failure() -> None:
    """By the time content is decrypted the passphrase has already succeeded and the user typed
    nothing, so a damaged file must not be reported as though a secret were wrong."""
    out = _node("""
  const dek = await lib.generateVaultDEK();
  const enc = await LegacyWriters.encryptFile(new TextEncoder().encode('hello'), dek);
  const bytes = new Uint8Array(enc instanceof ArrayBuffer ? enc : (enc.buffer || enc));
  bytes[bytes.length - 1] ^= 0xff;
  out(JSON.stringify({ content: await codeOf(() => lib.decryptFile(bytes, dek)) }));
""")
    assert out["content"] == "CONTENT_AUTH_FAILED"
    assert out["content"] != "AUTH_FAILED", "content damage must not read as a passphrase problem"


def test_absent_webcrypto_is_its_own_code_on_every_entry_point() -> None:
    """Without one probe this is unreachable: it surfaces as a TypeError from whichever line
    touched `subtle` first, and on the decrypt paths that would be reported as a bad passphrase."""
    out = _node("""
  out(JSON.stringify({
    generate: await codeOf(() => lib.generateKeypair()),
    decrypt:  await codeOf(() => lib.decryptPrivateEnvelope(%s, 'pw')),
    dek:      await codeOf(() => lib.generateVaultDEK()),
  }));
""" % json.dumps(_v1()), window="{}")
    assert out == {
        "generate": "CRYPTO_UNAVAILABLE",
        "decrypt": "CRYPTO_UNAVAILABLE",
        "dek": "CRYPTO_UNAVAILABLE",
    }


# Inputs every reader below accepts, written by a client with working crypto. The readers are then run by
# clients that cannot run their crypto, in three ways.
_READERS = """
  const VAULT = '11111111-1111-4111-8111-111111111111';
  const USER = '22222222-2222-4222-8222-222222222222';
  const LINK = '33333333-3333-4333-8333-333333333333';
  const OBJECT = '44444444-4444-4444-8444-444444444444';
  const Lib = require(%s);
  const kp = await lib.generateKeypair();
  const team = await lib.generateKeypair();
  const dek = await lib.generateVaultDEK();
  const indexKey = await lib.generateVaultDEK();
  const direct = { vaultId: VAULT, recipientUserId: USER, dekEpoch: 1 };
  const member = { vaultId: VAULT, recipientUserId: USER };
  const content = { vaultId: VAULT, objectId: OBJECT, dekEpoch: 1 };
  const d = await lib.wrapVaultDEKV2(dek, kp.publicKey, direct);
  const t = await lib.wrapTeamDEKV2(dek, team.publicKey, { vaultId: VAULT, dekEpoch: 1 });
  const p = await lib.wrapTeamPrivateKeyV2(team.privateKey, kp.publicKey, member);
  const i = await lib.wrapNameIndexKeyV2(indexKey, kp.publicKey, member);
  const l = await lib.wrapLinkTokenV2('token', kp.publicKey, { linkId: LINK, ownerId: USER });
  const s = await lib.sealKeyProofKey(dek, VAULT, 1);
  const lineage = { vaultId: VAULT, prevEpoch: 1, mode: 'direct', nextTeamEpoch: 1,
                    nextVerifierPem: s.publicKeyPem, nextDekCheck: s.dekCheck };
  const file = (await lib.encryptFileV2(new Uint8Array(4096 * 2 + 5).fill(7), dek, content,
                                        { chunkSize: 4096 })).bytes;
  const streamOf = bytes => new ReadableStream({ pull(c) { c.enqueue(bytes); c.close(); } });
  const READS = {
    unwrapVaultDEK_direct: c => c.unwrapVaultDEK(d.wrappedDEK, d.ephemeralPublicKey, kp.privateKey, direct),
    unwrapVaultDEK_team: c => c.unwrapVaultDEK(t.wrappedDEK, t.ephemeralPublicKey, team.privateKey,
                                               { vaultId: VAULT, dekEpoch: 1, teamMode: true }),
    unwrapPrivateKeyFromWrapped: c => c.unwrapPrivateKeyFromWrapped(p.wrappedKey, p.ephemeralPublicKey,
                                                                    kp.privateKey, false, member),
    unwrapNameIndexKeyV2: c => c.unwrapNameIndexKeyV2(i.wrappedKey, i.ephemeralPublicKey, kp.privateKey, member),
    unwrapLinkTokenV2: c => c.unwrapLinkTokenV2(l, kp.privateKey, { linkId: LINK, ownerId: USER }),
    openKeyProofKey: c => c.openKeyProofKey(s.sealedKey, s.publicKeyPem, dek, VAULT, 1),
    keyLineageTag: c => c.keyLineageTag(dek, lineage),
    decryptFileV2: c => c.decryptFileV2(file, dek, content),
    decryptBlobV2: c => c.decryptBlobV2(new Blob([file]), dek, content, () => {}),
    decryptStreamV2: c => c.decryptStreamV2(streamOf(file), file.length, dek, content, () => {}),
  };
  const answer = async fn => {
    try { await fn(); return 'read'; } catch (e) { return e && e.code ? e.code + ' @ ' + e.operation : String(e); }
  };
  const random = { getRandomValues: v => webcrypto.getRandomValues(v) };
  const bound = (t, k) => (typeof t[k] === 'function' ? t[k].bind(t) : t[k]);
"""


def test_without_its_crypto_a_reader_says_so_and_never_judges_the_input() -> None:
    """A step that turns every failure into one verdict on its input -- a malformed point, a wrap that does not
    authenticate, a damaged record -- lets CRYPTO_UNAVAILABLE through first. A client that cannot run its crypto
    has learned nothing about the input; calling it malformed or tampered with sends the user to a backup.

    Three ways to lose it: no platform crypto at all; a platform whose key agreement is broken, so that
    provider fails its self-test and the others pass; and crypto that goes away in the middle of a read, after
    the step before has worked.
    """
    out = _node(_READERS % json.dumps(str(CRYPTO_JS)) + """
  const working = {};
  for (const [name, read] of Object.entries(READS)) working[name] = await answer(() => read(lib));

  global.window = { crypto: random };
  const none = {};
  for (const [name, read] of Object.entries(READS)) none[name] = await answer(() => read(new Lib()));

  global.window = { crypto: Object.assign({}, random, { subtle: new Proxy(webcrypto.subtle, {
    get: (t, k) => k !== 'deriveBits' ? bound(t, k) : async (alg, ...rest) => {
      if (alg && alg.name === 'ECDH') { const e = new Error('no'); e.name = 'NotSupportedError'; throw e; }
      return t.deriveBits(alg, ...rest);
    },
  }) }) };
  const noKeyAgreement = {};
  for (const [name, read] of Object.entries(READS)) noKeyAgreement[name] = await answer(() => read(new Lib()));

  // The platform's crypto goes away as soon as an AES-GCM open has worked. Each client reads once first, so
  // its providers have checked themselves and the next read reaches the step after the open.
  let armed = false;
  const vanishing = new Proxy(webcrypto.subtle, {
    get: (t, k) => k !== 'decrypt' ? bound(t, k) : async (...args) => {
      const plain = await t.decrypt(...args);
      if (armed) global.window = { crypto: random };
      return plain;
    },
  });
  const midway = {};
  for (const name of ['openKeyProofKey', 'decryptFileV2', 'decryptBlobV2', 'decryptStreamV2']) {
    global.window = { crypto: Object.assign({}, random, { subtle: vanishing }) };
    const c = new Lib();
    armed = false;
    const first = await answer(() => READS[name](c));
    armed = true;
    midway[name] = [first, await answer(() => READS[name](c))];
  }
  out(JSON.stringify({ working, none, noKeyAgreement, midway }));
""")
    names = {"unwrapVaultDEK_direct", "unwrapVaultDEK_team", "unwrapPrivateKeyFromWrapped", "unwrapNameIndexKeyV2",
             "unwrapLinkTokenV2", "openKeyProofKey", "keyLineageTag", "decryptFileV2", "decryptBlobV2",
             "decryptStreamV2"}
    assert out["working"] == {name: "read" for name in names}
    assert out["none"] == {name: "CRYPTO_UNAVAILABLE @ subtle" for name in names}
    # Key agreement is what fails; a read that needs none of it still reads.
    agreement = {"unwrapVaultDEK_direct", "unwrapVaultDEK_team", "unwrapPrivateKeyFromWrapped",
                 "unwrapNameIndexKeyV2", "unwrapLinkTokenV2", "openKeyProofKey", "keyLineageTag"}
    assert out["noKeyAgreement"] == {name: ("CRYPTO_UNAVAILABLE @ provider.selfTest" if name in agreement
                                            else "read") for name in names}
    assert out["midway"] == {name: ["read", "CRYPTO_UNAVAILABLE @ subtle"]
                             for name in ("openKeyProofKey", "decryptFileV2", "decryptBlobV2", "decryptStreamV2")}


def test_every_catch_that_judges_its_input_lets_unavailable_crypto_through() -> None:
    """The source half of the test above, for every such catch, including those no harness can reach.

    A catch whose body turns the error into a verdict (`_fail`) must first rethrow CRYPTO_UNAVAILABLE, or
    every coded error. The exceptions decode base64 or JSON, which is not crypto.
    """
    source = CRYPTO_JS.read_text(encoding="utf-8")
    exempt = ("'.base64'", "`envelope.${field}.decode`")
    judged = []
    lines = source.splitlines()
    for at, line in enumerate(lines):
        catch = re.search(r"\} catch \((\w+)\) \{$", line)
        if not catch:
            continue
        name = catch.group(1)
        body = []
        for following in lines[at + 1:]:
            if re.match(r"\s*\}", following):
                break
            if not following.strip().startswith("//"):
                body.append(following.strip())
        if not any("_fail(" in stmt for stmt in body) or any(op in " ".join(body) for op in exempt):
            continue
        judged.append(at + 1)
        assert body[0] in (f"if (_isUnavailable({name})) throw {name};",
                           f"if ({name} && {name}.isCryptoError === true) throw {name};"), (at + 1, body)
    assert len(judged) == 28, judged
    helper = source[source.index("function _isUnavailable("):]
    helper = helper[: helper.index("\n}\n")]
    assert "err.isCryptoError === true" in helper and "CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE" in helper


def test_a_platform_that_fails_says_nothing_about_a_vaults_key_check() -> None:
    """The page offers the owner a reset of the vault's key where the check does not open. So only an authentication
    failure is WRAP_FAILED, and only bytes that are no key WRAP_INVALID."""
    out = _node(_READERS % json.dumps(str(CRYPTO_JS)) + """
  let at = null;
  const failing = new Proxy(webcrypto.subtle, {
    get: (t, k) => async (...args) => {
      if (at && at(k, args)) throw Object.assign(new Error('out of order'), { name: 'UnknownError' });
      return t[k](...args);
    },
  });
  global.window = { crypto: Object.assign({}, random, { subtle: failing }) };
  const c = new Lib();
  const read = (sealed, pem, key) => answer(() => c.openKeyProofKey(sealed, pem, key || dek, VAULT, 1));
  const said = { good: await read(s.sealedKey, s.publicKeyPem) };
  said.another_dek = await read(s.sealedKey, s.publicKeyPem, await lib.generateVaultDEK());
  said.no_public_key = await read(s.sealedKey, 'no key');
  at = k => k === 'decrypt';
  said.open = await read(s.sealedKey, s.publicKeyPem);
  at = (k, args) => k === 'importKey' && args[0] === 'pkcs8';
  said.key = await read(s.sealedKey, s.publicKeyPem);
  at = k => k === 'verify';
  said.point = await read(s.sealedKey, s.publicKeyPem);
  out(JSON.stringify(said));
""")
    failed = "CRYPTO_OPERATION_FAILED @ openKeyProofKey"
    assert out == {"good": "read", "another_dek": "WRAP_FAILED @ openKeyProofKey.auth",
                   "no_public_key": "WRAP_INVALID @ openKeyProofKey.publicKey",
                   "open": f"{failed}.auth", "key": f"{failed}.key", "point": f"{failed}.key"}


# ---------------------------------------------------------------------------------------------
# The shapes the rest of the system depends on
# ---------------------------------------------------------------------------------------------


def test_the_two_parse_methods_stay_synchronous() -> None:
    """Both are called for their throw, inside a plain try/catch, with the result used on the next
    line. Wrapping them in an async boundary would return a pending promise instead: the catch
    would never fire, so the corrupt-envelope guard would pass everything through, and the caller
    reading a field off the result would get undefined."""
    out = _node("""
  const legacy = JSON.stringify({ encrypted: 'AAAA', salt: 'AAAA', iterations: 600000 });
  const parsed = lib.parsePrivateEnvelope(legacy);
  let threw = false, code = null;
  try { lib.parsePrivateEnvelope('{{{'); } catch (e) { threw = true; code = e.code; }
  const kitText = JSON.stringify({
    type: 'dockvault-zk-recovery-key', version: 1,
    recovery: { encrypted: 'AAAA', salt: 'AAAA', iterations: 600000 },
  });
  const kit = lib.parseRecoveryKitFile(kitText);
  out(JSON.stringify({
    envelope_is_a_value: !(parsed instanceof Promise),
    guard_still_throws: threw,
    guard_code: code,
    kit_is_a_value: !(kit instanceof Promise),
    kit_field_readable: !!(kit && kit.kit),
  }));
""")
    assert out == {
        "envelope_is_a_value": True,
        "guard_still_throws": True,
        "guard_code": "ENVELOPE_INVALID",
        "kit_is_a_value": True,
        "kit_field_readable": True,
    }


def test_the_error_carries_a_branchable_code_and_an_unusable_message() -> None:
    """Callers branch on `.code`. `message` is deliberately not a sentence, so that if one ever
    reaches a user it reads as a bug rather than as advice."""
    out = _node("""
  let e = null;
  try { lib.parsePrivateEnvelope('{{{'); } catch (err) { e = err; }
  out(JSON.stringify({
    code: e.code,
    is_flagged: e.isCryptoError === true,
    message: e.message,
    // instanceof is NOT the mechanism: the module is a classic script in the browser and a
    // require here, and a prototype identity does not survive both.
    has_own_flag: Object.prototype.hasOwnProperty.call(e, 'isCryptoError'),
    keeps_cause: e.cause !== undefined,
  }));
""")
    assert out["code"] == "ENVELOPE_INVALID"
    assert out["is_flagged"] is True
    assert out["has_own_flag"] is True
    assert re.fullmatch(r"CryptoError\([A-Z_]+@[A-Za-z0-9_.]+\)", out["message"]), out["message"]
    assert out["keeps_cause"] is True, "the platform exception must survive for debug mode"


def test_the_default_export_shape_is_unchanged() -> None:
    """Seven Node harnesses construct the default export directly. The code set and error type
    hang off the class so `require` and the classic-script global see one shape."""
    out = _node("""
  out(JSON.stringify({
    default_is_the_class: typeof ECCCryptoLibrary === 'function',
    codes_attached: Object.keys(ECCCryptoLibrary.CODES || {}).length,
    error_attached: typeof ECCCryptoLibrary.CryptoError === 'function',
    codes_frozen: Object.isFrozen(ECCCryptoLibrary.CODES),
  }));
""")
    assert out["default_is_the_class"] is True
    assert out["error_attached"] is True
    assert out["codes_frozen"] is True
    assert out["codes_attached"] >= 13


# ---------------------------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------------------------


def test_production_console_output_is_operation_and_code_only() -> None:
    """The raw platform exception is the thing a bug reporter copies into a ticket."""
    out = _node("""
  await codeOf(() => lib.importPrivateKeyPEM(
      '-----BEGIN PRIVATE KEY-----\\nZm9v\\n-----END PRIVATE KEY-----'));
  await codeOf(() => lib.decryptPrivateEnvelope(%s, 'pw'));
  out(JSON.stringify({ lines: CONSOLE }));
""" % json.dumps(_v1()))
    lines = out["lines"]
    assert lines, "the failures should still be diagnosable"
    for line in lines:
        assert re.fullmatch(r"crypto [A-Za-z0-9_.]+ [A-Z_]+", line), line
        for leak in ("DOMException", "OperationError", "Error:", "at ", "atob"):
            assert leak not in line, f"platform detail leaked into production console: {line}"


def test_debug_mode_is_the_only_way_to_see_the_cause_and_ships_off() -> None:
    """An unpinned default is one careless edit away from shipping verbose."""
    assert "this.DEBUG = false;" in CRYPTO_JS.read_text(encoding="utf-8")
    bad_pem = "-----BEGIN PRIVATE KEY-----\\nZm9v\\n-----END PRIVATE KEY-----"
    out = _node("""
  const seen = {};
  lib.DEBUG = false;
  await codeOf(() => lib.importPrivateKeyPEM('%s'));
  seen.quiet_args = CONSOLE_ARGS.slice();
  seen.quiet_text = CONSOLE.slice();
  CONSOLE.length = 0; CONSOLE_ARGS.length = 0;
  lib.DEBUG = true;
  await codeOf(() => lib.importPrivateKeyPEM('%s'));
  seen.debug_args = CONSOLE_ARGS.slice();
  out(JSON.stringify(seen));
""" % (bad_pem, bad_pem))
    # Whether the cause is HANDED to the console is the property; a length threshold would have
    # passed on a one-character margin, and the stack the capture records excludes `cause`.
    assert out["quiet_args"] == [1], "production passed more than the code"
    assert out["debug_args"] == [2], "debug should hand over the cause as well"
    assert "KEY_UNUSABLE" in " ".join(out["quiet_text"])


def test_no_success_traces_survive() -> None:
    """They ran on every operation and each was a place a later edit could append something."""
    assert "console.log" not in CRYPTO_JS.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------------------------
# The interface side
# ---------------------------------------------------------------------------------------------


def test_the_interface_uses_codes_the_library_actually_defines() -> None:
    """The seam compares literals, so a typo would silently take the default branch forever.

    This is the check that makes literals safe: the design permits them precisely because it also
    requires this enumeration.
    """
    app = APP_JS.read_text(encoding="utf-8")
    seam = app[app.index("function safeMessageForCode("):]
    seam = seam[: seam.index("\nfunction ")]
    used = set(re.findall(r"case '([A-Z_]+)':", seam))
    assert used, "the seam should branch on codes"

    source = CRYPTO_JS.read_text(encoding="utf-8")
    block = source[source.index("const CRYPTO_ERROR_CODES = Object.freeze({"):]
    block = block[: block.index("});")]
    defined = set(re.findall(r"^\s+([A-Z_]+):", block, re.M))

    assert used <= defined, f"interface branches on codes the library never raises: {used - defined}"


def test_no_generic_handler_renders_a_crypto_error_message() -> None:
    """`message` is not a sentence. Every one of these sites used to render it, and after this
    change would have shown the literal `CryptoError(AUTH_FAILED@...)` to a user."""
    app = APP_JS.read_text(encoding="utf-8")
    for banned in (
        "showError('Failed to decrypt file: ' + e.message)",
        "showError('Zero-knowledge encryption failed: ' + e.message)",
        "showError('Encryption key setup failed: ' + err.message)",
        "Failed to preview: ${escapeHtml(e.message)}",
    ):
        assert banned not in app, f"still renders a crypto error message: {banned}"
    # And the seam is what replaced them.
    assert app.count("safeMessageForCode(") >= 10


def test_the_unsupported_envelope_no_longer_advises_a_refused_reregistration() -> None:
    """The server returns 409 while a keypair exists, and re-registering would orphan every
    wrapped vault key. Advising it was the single most harmful thing the old wording did."""
    app = APP_JS.read_text(encoding="utf-8")
    assert "incomplete or corrupt — re-register your key" not in app
    seam = app[app.index("function safeMessageForCode("):]
    seam = seam[: seam.index("\nfunction ")]
    label = "case 'ENVELOPE_UNSUPPORTED':"
    unsupported = seam[seam.index(label) + len(label):]
    unsupported = unsupported[: unsupported.index("case '")]
    assert unsupported.strip(), "sliced an empty branch; the anchor moved"
    assert "Do not re-register" in unsupported
    assert "newer version" in unsupported


def test_transport_failures_never_take_a_crypto_code() -> None:
    """Point decompression calls an authenticated, rate-limited endpoint. Dressing its 429 as a
    crypto code would let a server response answer through the code channel, which is exactly the
    oracle this contract is required to avoid."""
    source = CRYPTO_JS.read_text(encoding="utf-8")
    fn = source[source.index("async _decompressP384Point("):]
    fn = fn[: fn.index("\n    _arrayBufferToBase64(")]
    assert "isTransportError = true" in fn
    assert "CRYPTO_ERROR_CODES" not in fn, "a transport failure must not carry a crypto code"
    # And the boundary lets it through rather than coercing it.
    boundary = source[source.index("for (const [_name, _code] of Object.entries("):]
    assert "isTransportError" in boundary


def test_no_code_is_raised_from_a_server_response_field() -> None:
    """Whether some OTHER account has registered a key is guarded server-side against enumeration.
    Turning that answer into a stable code would rebuild the oracle on the client."""
    app = APP_JS.read_text(encoding="utf-8")
    for name, anchor in (("zkRecipientKey", "has_keypair"), ("zkShareVaultToUser", "shown.pem")):
        fn = app[app.index(f"async function {name}("):]
        fn = fn[: fn.index("\n}\n")]
        assert anchor in fn, "guard anchored on the wrong function"
        assert "safeMessageForCode" not in fn
        assert "CryptoError" not in fn


# ---------------------------------------------------------------------------------------------
# The oracle exclusions, exercised rather than grepped
# ---------------------------------------------------------------------------------------------


def test_a_server_status_never_becomes_a_crypto_code() -> None:
    """A rate-limited or refused decompression must not answer through the code channel.

    This is the phase's stop condition, and it is reachable in ordinary use: the ephemeral point
    is server-supplied, a compressed one triggers the round trip, and that endpoint is
    authenticated and rate limited. The earlier source-text check could not see this, because the
    conversion happened one frame ABOVE the function it inspected -- in a method with its own
    catch, which coerced the transport failure before the boundary could exempt it.
    """
    out = _node("""
  const compressed = new Uint8Array(Buffer.concat([Buffer.from([0x02]), Buffer.alloc(48, 1)]));
  const b64 = Buffer.from(compressed).toString('base64');
  const kp = await lib.generateKeypair();
  const seen = {};
  try { await lib.unwrapVaultDEK(Buffer.alloc(40).toString('base64'), b64, kp.privateKey); }
  catch (e) { seen.unwrap_code = e.code === undefined ? null : e.code;
              seen.unwrap_transport = !!e.isTransportError;
              seen.unwrap_status = e.status === undefined ? null : e.status; }
  try { await lib.unwrapPrivateKeyFromWrapped(Buffer.alloc(40).toString('base64'), b64, kp.privateKey); }
  catch (e) { seen.priv_code = e.code === undefined ? null : e.code;
              seen.priv_transport = !!e.isTransportError; }
  out(JSON.stringify(seen));
""", window="{ crypto: webcrypto }", extra="""
global.localStorage = { getItem: () => 'test-token' };
global.fetch = async () => ({ ok: false, status: 429, statusText: 'Too Many Requests' });
""")
    assert out["unwrap_code"] is None, f"a 429 surfaced as the crypto code {out['unwrap_code']}"
    assert out["unwrap_transport"] is True
    assert out["unwrap_status"] == 429, "the status should survive for diagnosis"
    assert out["priv_code"] is None
    assert out["priv_transport"] is True


def test_the_authentication_path_does_not_absorb_other_failures() -> None:
    """The one path whose wording blames the user's passphrase must report only authentication.

    An unusable algorithm reported here as AUTH_FAILED is exactly the mislabel this phase exists
    to remove -- the passphrase would be correct and the user would be told it was not.
    """
    out = _node("""
  const kp = await lib.generateKeypair();
  const blob = JSON.stringify(
      await lib.encryptPrivateKey(await lib.exportPrivateKeyPEM(kp.privateKey), 'pw'));
  const Lib = require(%s);
  const unusableDecrypt = () => new Proxy(webcrypto.subtle, {
      get: (t, k) => k === 'decrypt'
          ? async () => { const err = new Error('no'); err.name = 'NotSupportedError'; throw err; }
          : (typeof t[k] === 'function' ? t[k].bind(t) : t[k]),
  });
  // The decrypt fails only after the client has checked its crypto and found it working: the
  // providers' self-tests run once, on first use, so this instance opens one envelope first.
  const later = new Lib();
  const warmed = (await later.decryptPrivateEnvelope(blob, 'pw')).startsWith('-----BEGIN');
  later._subtle = unusableDecrypt;
  // The decrypt fails from the start, so the client's check of its crypto finds it.
  const fromStart = new Lib();
  fromStart._subtle = unusableDecrypt;
  let failedClosed = null;
  try { await fromStart.decryptPrivateEnvelope(blob, 'pw'); } catch (e) { failedClosed = [e.code, e.operation]; }
  out(JSON.stringify({
    warmed,
    genuine_wrong_passphrase: await codeOf(() => lib.decryptPrivateEnvelope(blob, 'WRONG')),
    algorithm_unusable:       await codeOf(() => later.decryptPrivateEnvelope(blob, 'pw')),
    unusable_from_the_start:  failedClosed,
  }));
""" % json.dumps(str(CRYPTO_JS)))
    assert out["warmed"] is True
    # Still one outcome for the case that genuinely is one outcome...
    assert out["genuine_wrong_passphrase"] == "AUTH_FAILED"
    # ...and emphatically not for the case that is not.
    assert out["algorithm_unusable"] != "AUTH_FAILED"
    assert out["algorithm_unusable"] == "CRYPTO_OPERATION_FAILED"
    # A platform whose AES-GCM cannot decrypt at all fails the client's check of its crypto, and
    # says so -- before the step whose failure would blame the passphrase.
    assert out["unusable_from_the_start"] == ["CRYPTO_UNAVAILABLE", "provider.selfTest"]


# ---------------------------------------------------------------------------------------------
# Interface wiring the source-text checks could not see
# ---------------------------------------------------------------------------------------------


def test_the_restore_flow_keeps_the_kit_code() -> None:
    """A kit written by a NEWER build is good, and calling it invalid invites the user to discard
    the only copy of their key. The restore path used to swallow every code from the parser, which
    made two branches of the message table unreachable."""
    app = APP_JS.read_text(encoding="utf-8")
    fn = app[app.index("async function zkRestoreFromRecoveryKey("):]
    fn = fn[: fn.index("\nasync function ")]
    parse = fn[fn.index("parseRecoveryKitFile"):]
    parse = parse[: parse.index("\n    const ")]
    assert "catch (_)" not in parse, "the kit code is being discarded again"
    assert "safeMessageForCode" in parse


def test_every_seam_branch_is_reachable_from_some_call_site() -> None:
    """A handled code that nothing can raise is dead reassurance: the table looks complete while
    the user still gets the wrong sentence. Checking `used <= defined` alone cannot catch it."""
    app = APP_JS.read_text(encoding="utf-8")
    seam = app[app.index("function safeMessageForCode("):]
    seam = seam[: seam.index("\nfunction ")]
    handled = set(re.findall(r"case '([A-Z_]+)':", seam))

    source = CRYPTO_JS.read_text(encoding="utf-8")
    raised = set(re.findall(r"CRYPTO_ERROR_CODES\.([A-Z_]+)", source))
    raised |= set(re.findall(r"safeMessageForCode\('([A-Z_]+)'", app))

    unreachable = handled - raised
    assert not unreachable, f"the interface handles codes nothing can produce: {unreachable}"


def test_no_console_call_of_the_page_hands_over_an_error() -> None:
    """An error KEEPS the platform exception as its cause, and developer tools expand that; elsewhere it prints its
    call stack and its message, which can quote what was read. The console gets the error's kind (errorKind)."""
    handed = re.compile(r"console\.\w+\((?:[^;\n]*[\s(,:?])?(?:e|err|error)(?:\.(?:message|stack|cause))?\s*\)*;")
    offenders = [f"{path.name}: {line.strip()}"
                 for path in sorted((ROOT / "static" / "js").glob("*.js"))
                 for line in path.read_text(encoding="utf-8").splitlines()
                 if handed.search(re.sub(r"errorKind\(\w+\)", "''", line))]
    # The library's own debug line, printed only where a developer has switched DEBUG on.
    assert offenders == ["ecc_crypto.js: console.error(`crypto ${operation} ${code}`, err);"]


def test_the_console_is_told_the_kind_of_a_failure() -> None:
    app = APP_JS.read_text(encoding="utf-8")
    cut = "\n".join(app[(at := app.index(f"function {name}(")): app.index("\n}", at) + 2]
                    for name in ("isCodedCryptoError", "errorKind"))
    out = _node(cut + """
  const said = [];
  for (const thrown of [() => { throw new TypeError('Failed to fetch'); }, () => JSON.parse('my secret'),
                        () => { throw new DOMException('no', 'AbortError'); },
                        () => { throw new DOMException('no', 'OperationError'); },
                        () => { throw Object.assign(new Error('Vault "Payroll" is locked'), { status: 409 }); },
                        () => { throw Object.assign(new Error('x'), { isCryptoError: true, code: 'KEY_UNUSABLE' }); },
                        () => { throw Object.assign(new Error('x'), { code: 'my code' }); },
                        () => { throw 'my text'; }, () => { throw null; }]) {
    try { thrown(); } catch (e) { said.push(errorKind(e)); }
  }
  out(JSON.stringify({ said }));
""")
    assert out["said"] == ["TypeError", "SyntaxError", "AbortError", "UNCODED", "HTTP 409", "KEY_UNUSABLE", "Error",
                           "UNCODED", "UNCODED"]


def test_the_listing_swallow_all_still_reports_an_unusable_platform() -> None:
    """Swallowing one damaged name is right; swallowing every row because the platform has no
    WebCrypto leaves a directory of padlocks and no explanation."""
    app = APP_JS.read_text(encoding="utf-8")
    fn = app[app.index("async function zkDecryptListingNames("):]
    fn = fn[: fn.index("\n// ")]
    assert "CRYPTO_UNAVAILABLE" in fn
    assert "🔒 Encrypted name" in fn, "anchored on the wrong function"


def test_authentication_is_raised_where_observed_never_defaulted_to() -> None:
    """Key derivation runs BEFORE the decrypt, so a boundary that fell back to AUTH_FAILED would
    report a derivation failure as a wrong passphrase.

    That is the same mislabel the whole contract exists to remove, arriving by a different route:
    narrowing the inner catch is not enough while the boundary hands the code out as a default.
    """
    out = _node("""
  const kp = await lib.generateKeypair();
  const blob = JSON.stringify(
      await lib.encryptPrivateKey(await lib.exportPrivateKeyPEM(kp.privateKey), 'pw'));
  const CryptoLib = require(%s);

  const derivationBroken = new CryptoLib();
  derivationBroken._deriveKeyFromPassword = async () => { throw new TypeError('derive failed'); };

  const legacyDerivationBroken = new CryptoLib();
  legacyDerivationBroken._deriveKeyFromPassword = async () => { throw new TypeError('derive failed'); };

  out(JSON.stringify({
    derivation_v1:     await codeOf(() => derivationBroken.decryptPrivateEnvelope(blob, 'pw')),
    derivation_legacy: await codeOf(() => legacyDerivationBroken.decryptPrivateKey(
                          JSON.parse(blob).encrypted, 'pw', JSON.parse(blob).salt, 600000)),
    real_wrong_pass:   await codeOf(() => lib.decryptPrivateEnvelope(blob, 'WRONG')),
  }));
""" % json.dumps(str(CRYPTO_JS)))
    assert out["derivation_v1"] != "AUTH_FAILED", "a derivation failure blamed the passphrase"
    assert out["derivation_v1"] == "CRYPTO_OPERATION_FAILED"
    assert out["derivation_legacy"] != "AUTH_FAILED"
    # The control: the case that genuinely IS authentication still says so.
    assert out["real_wrong_pass"] == "AUTH_FAILED"


def test_the_console_keeps_the_finer_operation_label() -> None:
    """The envelope contract promises rule identity survives as a diagnostic. The boundary logged
    its own method name, which threw that away at the last step -- `envelope.v1.kdf` became
    `parsePrivateEnvelope`, and the one thing the debug line was for was gone."""
    out = _node("""
  await codeOf(() => lib.parsePrivateEnvelope(%s));
  out(JSON.stringify({ lines: CONSOLE }));
""" % json.dumps(_v1(kdf="scrypt")))
    joined = " ".join(out["lines"])
    assert "envelope.v1.kdf" in joined, joined
    assert "ENVELOPE_UNSUPPORTED" in joined, joined


def test_no_user_facing_message_on_a_crypto_path_renders_the_raw_message() -> None:
    """`message` is shaped `CryptoError(CODE@op)` on purpose. A toast that concatenates it shows
    the user contract internals dressed as advice -- which is worse than the sentence it replaced,
    because at least that one was a sentence."""
    app = APP_JS.read_text(encoding="utf-8")
    blocks = re.split(r"\n(?=(?:async )?function )", app)
    offenders = []
    for block in blocks:
        if "eccLib()" not in block:
            continue
        name = re.match(r"(?:async )?function (\w+)", block)
        for line in block.splitlines():
            if re.search(r"showError\([^)]*\+\s*(e|err|error)\.message", line):
                offenders.append(f"{name.group(1) if name else '?'}: {line.strip()}")
    assert not offenders, f"renders a crypto error's message to the user: {offenders}"
