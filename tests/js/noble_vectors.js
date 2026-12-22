#!/usr/bin/env node
'use strict';

// Harness for the browser's vendored ML-KEM and SHA-3 (static/js/vendor/noble/noble-pq.js). It prints one JSON
// object; tests/test_noble_vendor_js.py reads it.
//
// The bundle is loaded as a page loads it: a classic script in a context of its own, with WebCrypto and nothing
// else, and read through the one global it defines. The hybrid KEM MLKEM1024-P384 is then put together the way a
// page will: ML-KEM-1024 and SHAKE256 and SHA3-256 from the bundle, P-384 from the platform. The test-only bundle
// (tests/js/vendor/noble-hybrid-test.js) adds noble's own whole hybrid KEM, as a second implementation.
//
// With no argument it runs every published vector in tests/fixtures/crypto/published-mlkem1024-p384/ and prints,
// for each set, { count, failures }. Each failure names its case and what differed. It then runs this
// repository's own frozen vectors the same way: every version-3 wrap of tests/fixtures/crypto/hybrid-wrap-v3/,
// opened with its recipient's key under an info built here from the case's context, and the proof of possession
// of tests/fixtures/crypto/pq-registration-v1/ with the seals that must not open. Nothing here takes a context,
// an info or a key from the file without computing it first: the file's bytes are only compared.
//
// Given a file of operations as its one argument, it runs them and prints their results, for the checks against
// the server's library:
//   decapsulate  [{ seed, enc }]                      -> [{ shared_secret }]
//   encapsulate  [{ public_key }]                     -> [{ enc, shared_secret }]
//   open         [{ seed, wrap, info }]               -> [{ plaintext }] (HPKE base mode, empty associated data)
// Byte strings are hex. An operation never carries an expected answer: the test compares.

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const zlib = require('zlib');
const nodeCrypto = require('crypto');

const ROOT = path.resolve(__dirname, '../..');
const WEB = path.join(ROOT, 'static/js/vendor/noble/noble-pq.js');
const TEST = path.join(ROOT, 'tests/js/vendor/noble-hybrid-test.js');
const PUBLISHED = path.join(ROOT, 'tests/fixtures/crypto/published-mlkem1024-p384');
const WRAPS_V3 = path.join(ROOT, 'tests/fixtures/crypto/hybrid-wrap-v3');
const REGISTRATION = path.join(ROOT, 'tests/fixtures/crypto/pq-registration-v1');

const EK_PQ = 1568;
const CT_PQ = 1568;
const POINT = 97;
const LABEL = Buffer.from('MLKEM1024-P384', 'ascii');
const KEM_SUITE = Buffer.from([0x4b, 0x45, 0x4d, 0x00, 0x51]);       // "KEM" || 0x0051
const HPKE_SUITE = Buffer.from([0x48, 0x50, 0x4b, 0x45, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02]);  // HPKE || kem kdf aead
const P384_ORDER = BigInt('0x' + 'ffffffffffffffffffffffffffffffffffffffffffffffff'
  + 'c7634d81f4372ddf581a0db248b0a77aecec196accc52973');

function load(file, name) {
  const context = { crypto: nodeCrypto.webcrypto };
  context.globalThis = context;
  context.self = context;
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(file, 'utf8') + `\n;globalThis.__out = ${name};`, context, { filename: file });
  return context.__out;
}

const noble = load(WEB, 'DockVaultNoble');
const second = load(TEST, 'DockVaultNobleTest');

const hex = (b) => Buffer.from(b).toString('hex');
// A long value in this repository's vectors is a list of hex lines, read as one.
const bytes = (h) => Uint8Array.from(Buffer.from([].concat(h).join(''), 'hex'));
// noble takes a Uint8Array and refuses a Buffer, so what is joined with Buffer.concat is copied back.
const cat = (...parts) => Uint8Array.from(Buffer.concat(parts.map((x) => Buffer.from(x))));
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

function readJson(name, dir = PUBLISHED) {
  let data = fs.readFileSync(path.join(dir, name));
  if (name.endsWith('.gz')) data = zlib.gunzipSync(data);
  return JSON.parse(data.toString('utf8'));
}

// ------------------------------------------------------------------------------------------- the page's composition

function p384Point(scalar) {
  const ecdh = nodeCrypto.createECDH('secp384r1');
  ecdh.setPrivateKey(Buffer.from(scalar));
  return Uint8Array.from(ecdh.getPublicKey(null, 'uncompressed'));
}

function p384Shared(scalar, point) {
  if (point.length !== POINT || point[0] !== 0x04) throw new Error('a P-384 point here is 97 bytes, uncompressed');
  const ecdh = nodeCrypto.createECDH('secp384r1');
  ecdh.setPrivateKey(Buffer.from(scalar));
  return Uint8Array.from(ecdh.computeSecret(Buffer.from(point)));
}

function expandSeed(seed) {
  if (seed.length !== 32) throw new Error('a hybrid seed is 32 bytes');
  const out = noble.shake256(seed, { dkLen: 64 + 48 });
  const scalar = out.slice(64);
  const n = BigInt('0x' + hex(scalar));
  if (n === 0n || n >= P384_ORDER) throw new Error('this seed gives no P-384 scalar');
  return { mlkemSeed: out.slice(0, 64), scalar };
}

function keyFromHalves(mlkemSeed, scalar) {
  const pq = noble.ml_kem1024.keygen(mlkemSeed);
  const point = p384Point(scalar);
  return { pq, scalar, point, publicKey: cat(pq.publicKey, point) };
}

function keyFromSeed(seed) {
  const { mlkemSeed, scalar } = expandSeed(seed);
  return keyFromHalves(mlkemSeed, scalar);
}

function combine(ssPq, ssT, ctT, ekT) {
  return noble.sha3_256(cat(ssPq, ssT, ctT, ekT, LABEL));
}

// Both halves' secrets as well as the combined one, so that a vector can name where a difference starts.
function decapsulateParts(key, enc) {
  if (enc.length !== CT_PQ + POINT) throw new Error('a KEM output is 1,665 bytes');
  const ctT = enc.slice(CT_PQ);
  const ssPq = noble.ml_kem1024.decapsulate(enc.slice(0, CT_PQ), key.pq.secretKey);
  const ssT = p384Shared(key.scalar, ctT);
  return { ssPq, ssT, sharedSecret: combine(ssPq, ssT, ctT, key.point) };
}

function decapsulate(seed, enc) {
  return decapsulateParts(keyFromSeed(seed), enc).sharedSecret;
}

function encapsulate(publicKey, randomness) {
  if (publicKey.length !== EK_PQ + POINT) throw new Error('a hybrid public key is 1,665 bytes');
  const ekT = publicKey.slice(EK_PQ);
  const r = randomness || nodeCrypto.randomBytes(32 + 48);
  const pq = noble.ml_kem1024.encapsulate(publicKey.slice(0, EK_PQ), Uint8Array.from(r.slice(0, 32)));
  const oneTime = Uint8Array.from(r.slice(32));
  const ctT = p384Point(oneTime);
  const ss = combine(pq.sharedSecret, p384Shared(oneTime, ekT), ctT, ekT);
  return { enc: cat(pq.cipherText, ctT), sharedSecret: ss };
}

function labeledDerive(ikm, label, length) {
  const l = Buffer.from(label, 'ascii');
  const head = Buffer.alloc(2);
  head.writeUInt16BE(l.length);
  const len = Buffer.alloc(2);
  len.writeUInt16BE(length);
  return noble.shake256(cat(ikm, Buffer.from('HPKE-v1'), KEM_SUITE, head, l, len), { dkLen: length });
}

// RFC 9180, base mode, HKDF-SHA384 and AES-256-GCM, written out on the platform's HMAC.
const hmac = (key, data) => nodeCrypto.createHmac('sha384', key.length ? key : Buffer.alloc(48)).update(data).digest();
function labeledExtract(salt, label, ikm) {
  return hmac(salt, Buffer.concat([Buffer.from('HPKE-v1'), HPKE_SUITE, Buffer.from(label), ikm]));
}
function labeledExpand(prk, label, info, length) {
  const head = Buffer.alloc(2);
  head.writeUInt16BE(length);
  const full = Buffer.concat([head, Buffer.from('HPKE-v1'), HPKE_SUITE, Buffer.from(label), info]);
  let out = Buffer.alloc(0);
  let block = Buffer.alloc(0);
  for (let i = 1; out.length < length; i++) {
    block = hmac(prk, Buffer.concat([block, full, Buffer.from([i])]));
    out = Buffer.concat([out, block]);
  }
  return out.slice(0, length);
}
function keySchedule(sharedSecret, info) {
  const pskIdHash = labeledExtract(Buffer.alloc(0), 'psk_id_hash', Buffer.alloc(0));
  const infoHash = labeledExtract(Buffer.alloc(0), 'info_hash', info);
  const context = Buffer.concat([Buffer.from([0]), pskIdHash, infoHash]);
  const secret = labeledExtract(Buffer.from(sharedSecret), 'secret', Buffer.alloc(0));
  return {
    key: labeledExpand(secret, 'key', context, 32),
    baseNonce: labeledExpand(secret, 'base_nonce', context, 12),
  };
}
function aeadOpen(key, nonce, sealed, aad) {
  const d = nodeCrypto.createDecipheriv('aes-256-gcm', key, nonce);
  d.setAuthTag(sealed.slice(sealed.length - 16));
  d.setAAD(aad);
  return Buffer.concat([d.update(sealed.slice(0, sealed.length - 16)), d.final()]);
}
function seqNonce(base, seq) {
  const n = Buffer.from(base);
  const s = Buffer.alloc(12);
  s.writeBigUInt64BE(BigInt(seq), 4);
  for (let i = 0; i < 12; i++) n[i] ^= s[i];
  return n;
}

// ------------------------------------------------------------------------------------------- the published vectors

function run(name, cases, check) {
  const failures = [];
  for (const c of cases) {
    try {
      const why = check(c);
      if (why) failures.push(`${c.id}: ${why}`);
    } catch (e) {
      failures.push(`${c.id}: threw ${e.message}`);
    }
  }
  return { count: cases.length, failures };
}

function groups(doc, fn) {
  const out = [];
  for (const g of doc.testGroups) {
    if (fn && g.function !== fn) continue;
    for (const t of g.tests) out.push({ ...t, id: `tc${t.tcId}` });
  }
  return out;
}

function throws(f) {
  try { f(); return false; } catch (e) { return true; }
}

function published() {
  const kem = noble.ml_kem1024;
  const sets = {};
  const concrete = readJson('concrete-mlkem1024-p384.json').map((v, i) => ({ ...v, id: `v${i}` }));
  sets.concrete_page = run('concrete', concrete, (v) => {
    const seed = bytes(v.seed);
    const { mlkemSeed, scalar } = expandSeed(seed);
    if (!same(mlkemSeed, bytes(v.decapsulation_key_pq))) return 'ML-KEM seed';
    if (!same(scalar, bytes(v.decapsulation_key_t))) return 'P-384 scalar';
    if (!same(keyFromSeed(seed).publicKey, bytes(v.encapsulation_key))) return 'public key';
    const e = encapsulate(bytes(v.encapsulation_key), bytes(v.randomness));
    if (!same(e.enc, bytes(v.ciphertext))) return 'ciphertext';
    if (!same(e.sharedSecret, bytes(v.shared_secret))) return 'encapsulated secret';
    if (!same(decapsulate(seed, bytes(v.ciphertext)), bytes(v.shared_secret))) return 'decapsulated secret';
    return null;
  });
  sets.concrete_second = run('concrete', concrete, (v) => {
    const h = second.ml_kem1024_p384;
    const k = h.keygen(bytes(v.seed));
    if (!same(k.publicKey, bytes(v.encapsulation_key))) return 'public key';
    const e = h.encapsulate(bytes(v.encapsulation_key), bytes(v.randomness));
    if (!same(e.cipherText, bytes(v.ciphertext)) || !same(e.sharedSecret, bytes(v.shared_secret))) return 'encaps';
    if (!same(h.decapsulate(bytes(v.ciphertext), bytes(v.seed)), bytes(v.shared_secret))) return 'decaps';
    return null;
  });
  const hpke = readJson('hpke-pq-mlkem1024-p384.json').map((v, i) => ({ ...v, id: `hpke${i}` }));
  sets.hpke = run('hpke', hpke, (v) => {
    const seed = labeledDerive(bytes(v.ikmR), 'DeriveKeyPair', 32);
    if (!same(seed, bytes(v.skRm))) return 'seed from ikmR';
    if (!same(keyFromSeed(seed).publicKey, bytes(v.pkRm))) return 'public key';
    const ss = decapsulate(seed, bytes(v.enc));
    if (!same(ss, bytes(v.shared_secret))) return 'shared secret';
    const ks = keySchedule(ss, Buffer.from(bytes(v.info)));
    if (!same(ks.key, bytes(v.key)) || !same(ks.baseNonce, bytes(v.base_nonce))) return 'key schedule';
    for (let seq = 0; seq < v.encryptions.length; seq++) {
      const e = v.encryptions[seq];
      const pt = aeadOpen(ks.key, seqNonce(ks.baseNonce, seq), Buffer.from(bytes(e.ct)), Buffer.from(bytes(e.aad)));
      if (!same(pt, bytes(e.pt))) return `encryption ${seq}`;
    }
    return null;
  });
  const acvpKeygen = readJson('acvp-mlkem1024-keygen.json.gz');
  sets.acvp_keygen = run('acvp', groups(acvpKeygen), (t) => {
    const k = kem.keygen(cat(bytes(t.d), bytes(t.z)));
    if (!same(k.publicKey, bytes(t.ek))) return 'ek';
    if (!same(k.secretKey, bytes(t.dk))) return 'dk';
    return null;
  });
  const acvp = readJson('acvp-mlkem1024-encapdecap.json.gz');
  sets.acvp_encapsulation = run('acvp', groups(acvp, 'encapsulation'), (t) => {
    const e = kem.encapsulate(bytes(t.ek), bytes(t.m));
    return same(e.cipherText, bytes(t.c)) && same(e.sharedSecret, bytes(t.k)) ? null : 'c or k';
  });
  sets.acvp_decapsulation = run('acvp', groups(acvp, 'decapsulation'), (t) => (
    same(kem.decapsulate(bytes(t.c), bytes(t.dk)), bytes(t.k)) ? null : 'k'));
  sets.acvp_encapsulation_key_check = run('acvp', groups(acvp, 'encapsulationKeyCheck'), (t) => {
    const refused = throws(() => kem.encapsulate(bytes(t.ek)));
    return refused === !t.testPassed ? null : `refused=${refused}`;
  });
  sets.acvp_decapsulation_key_check = run('acvp', groups(acvp, 'decapsulationKeyCheck'), (t) => {
    const refused = throws(() => kem.decapsulate(new Uint8Array(CT_PQ), bytes(t.dk)));
    return refused === !t.testPassed ? null : `refused=${refused}`;
  });
  sets.wycheproof_keygen = run('wp', groups(readJson('wycheproof-mlkem_1024_keygen_seed_test.json.gz')), (t) => {
    const k = kem.keygen(bytes(t.seed));
    return same(k.publicKey, bytes(t.ek)) && same(k.secretKey, bytes(t.dk)) ? null : 'ek or dk';
  });
  sets.wycheproof_decaps = run('wp', groups(readJson('wycheproof-mlkem_1024_test.json.gz')), (t) => {
    if (t.result === 'invalid') {
      return throws(() => kem.decapsulate(bytes(t.c), kem.keygen(bytes(t.seed)).secretKey)) ? null : 'not refused';
    }
    const k = kem.keygen(bytes(t.seed));
    if (t.ek && !same(k.publicKey, bytes(t.ek))) return 'ek';
    return same(kem.decapsulate(bytes(t.c), k.secretKey), bytes(t.K)) ? null : 'K';
  });
  sets.wycheproof_encaps = run('wp', groups(readJson('wycheproof-mlkem_1024_encaps_test.json.gz')), (t) => {
    if (t.result === 'invalid') return throws(() => kem.encapsulate(bytes(t.ek), bytes(t.m))) ? null : 'not refused';
    const e = kem.encapsulate(bytes(t.ek), bytes(t.m));
    return same(e.cipherText, bytes(t.c)) && same(e.sharedSecret, bytes(t.K)) ? null : 'c or K';
  });
  return { exports: Object.keys(noble).sort(), sets };
}

// ------------------------------------------------------------------------------------------- this repository's own

// docs/design/vault-zk-hybrid-wrap-v3.md, written out from the document: the labels of 5.1 with the purpose of
// section 4 and the suite each label belongs to, the context of 5.2, the proof context of 5.4 and the info of 5.
const WRAP_KINDS = {
  direct: { purpose: 0x01, suite: 0x0204, label: 'dv-w3-direct' },
  team: { purpose: 0x02, suite: 0x0213, label: 'dv-w3-teamdek' },
  teampriv: { purpose: 0x03, suite: 0x0223, label: 'dv-w3-teampriv' },
  index: { purpose: 0x05, suite: 0x0232, label: 'dv-w3-index' },
  linktoken: { purpose: 0x06, suite: 0x0242, label: 'dv-w3-link' },
};
const SUBJECT_TYPES = { vault: 0x01, 'note-link': 0x02, 'file-link': 0x03, 'upload-link': 0x04 };
const RECIPIENT_TYPES = { user: 0x01, team: 0x02 };
const KEY_SUITE_HYBRID = 0x0102;
const KEY_SUITE_P384 = 0x0101;
const POP_LABEL = 'dv-w3-pop';
const PROOF_SUITE = 0x0705;
const SUBJECT_ACCOUNT = 0x05;
const MAX_GENERATION = 2 ** 31 - 1;
const MAX_EXPIRY = 2n ** 64n - 1n;
const HEAD = 8;
const ENC = CT_PQ + POINT;
const TAG = 16;
const CLASSICAL_RECORD = 185;

const sha384 = (b) => Uint8Array.from(nodeCrypto.createHash('sha384').update(Buffer.from(b)).digest());

function u16(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
}
function u32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
}
function u64(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(n);
  return b;
}
function whole(n, low, high, what) {
  if (!Number.isInteger(n) || n < low || n > high) throw new Error(`${what} out of range`);
  return n;
}
function checkLabel(label) {
  if (!/^[a-z0-9-]{1,15}$/.test(label)) throw new Error('a label is 1 to 15 lowercase letters, digits, hyphens');
  return Buffer.from(label, 'ascii');
}
// Lowercased first; anything that is then not a hyphenated UUID is refused before it is encoded.
function uuidText(id) {
  const text = String(id).toLowerCase();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(text)) throw new Error('not a UUID');
  return Buffer.from(text, 'ascii');
}
function suiteId(text) {
  return whole(Number(text), 0, 0xffff, 'a suite id');
}
// Each field is a two-byte big-endian length, then its bytes.
function fields(values) {
  const parts = [];
  for (const v of values) parts.push(u16(v.length), v);
  return cat(...parts);
}
function header(purpose, suite) {
  return cat(Buffer.from('DVZ2', 'ascii'), [0x03, purpose], u16(suite));
}
function infoFor(label, context) {
  const l = checkLabel(label);
  return cat([l.length], l, sha384(context));
}

function wrapContext(kind, ctx, recipientPublicKey) {
  if (!(ctx.subject_type in SUBJECT_TYPES)) throw new Error('subject type');
  if (!(ctx.recipient_type in RECIPIENT_TYPES)) throw new Error('recipient type');
  if (recipientPublicKey.length !== EK_PQ + POINT) throw new Error('a hybrid public key is 1,665 bytes');
  // The link token's epoch is 0; every other epoch, like every generation, is 1 to 2^31 - 1.
  const epochLow = kind.purpose === 0x06 ? 0 : 1;
  const epochHigh = kind.purpose === 0x06 ? 0 : MAX_GENERATION;
  return fields([
    checkLabel(kind.label),
    header(kind.purpose, kind.suite),
    Buffer.from([SUBJECT_TYPES[ctx.subject_type]]),
    uuidText(ctx.subject_id),
    Buffer.from([RECIPIENT_TYPES[ctx.recipient_type]]),
    uuidText(ctx.recipient_id),
    u16(suiteId(ctx.recipient_key_suite)),
    u32(whole(ctx.recipient_generation, 1, MAX_GENERATION, 'a generation')),
    sha384(recipientPublicKey),
    u32(whole(ctx.epoch, epochLow, epochHigh, 'the epoch')),
  ]);
}

// The ten fields of 5.4, each as its bytes, in order.
function popFields(ctx, publicKey) {
  if (publicKey.length !== EK_PQ + POINT) throw new Error('a hybrid public key is 1,665 bytes');
  if (!Number.isInteger(ctx.expiry) || BigInt(ctx.expiry) < 0n || BigInt(ctx.expiry) > MAX_EXPIRY) {
    throw new Error('the expiry out of range');
  }
  return [
    checkLabel(POP_LABEL),
    u16(PROOF_SUITE),
    Buffer.from([SUBJECT_ACCOUNT]),
    uuidText(ctx.person_id),
    uuidText(ctx.component_id),
    u16(KEY_SUITE_HYBRID),
    u32(whole(ctx.generation, 1, MAX_GENERATION, 'a generation')),
    sha384(publicKey),
    uuidText(ctx.challenge_id),
    u64(BigInt(ctx.expiry)),
  ];
}

// Body A of section 6 after the header: enc || ct, opened at sequence 0 with empty associated data.
function openSealed(key, sealed, info) {
  const kem = decapsulateParts(key, sealed.slice(0, ENC));
  const ks = keySchedule(kem.sharedSecret, Buffer.from(info));
  const plaintext = aeadOpen(ks.key, ks.baseNonce, Buffer.from(sealed.slice(ENC)), Buffer.alloc(0));
  return { ...kem, ...ks, plaintext };
}

// The page's HMAC: WebCrypto, as the browser computes the answer.
async function webHmacSha384(key, message) {
  const subtle = nodeCrypto.webcrypto.subtle;
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-384' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, message));
}

// A team private-key list of section 8, read by its rules; the records in order.
function teamRecords(plaintext, epoch) {
  const b = Buffer.from(plaintext);
  const out = [];
  let at = 0;
  let last = -1;
  while (at < b.length) {
    if (b.length - at < 10) throw new Error('a record head cut short');
    const suite = b.readUInt16BE(at);
    const generation = b.readUInt32BE(at + 2);
    const length = b.readUInt32BE(at + 6);
    if (length < 1 || length > 4096 || at + 10 + length > b.length) throw new Error('a secret length');
    if (suite === 0x0000 || suite === 0xffff) throw new Error('a reserved key suite id');
    if (suite <= last) throw new Error('records out of order');
    if (generation !== epoch) throw new Error('a record of another generation');
    out.push({ suite, generation, secret: Uint8Array.from(b.slice(at + 10, at + 10 + length)) });
    last = suite;
    at += 10 + length;
  }
  if (out.length > 8) throw new Error('more than 8 records');
  return out;
}

// The classical record: its point computed from the private scalar, checked against the key's embedded point.
function classicalKey(der) {
  if (der.length !== CLASSICAL_RECORD) throw new Error('the classical record is 185 bytes');
  const jwk = nodeCrypto.createPrivateKey({ key: Buffer.from(der), format: 'der', type: 'pkcs8' })
    .export({ format: 'jwk' });
  if (jwk.crv !== 'P-384') throw new Error('the classical record is not a P-384 key');
  const scalar = Uint8Array.from(Buffer.from(jwk.d, 'base64url'));
  const point = p384Point(scalar);
  if (!same(point, cat([0x04], Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')))) {
    throw new Error('the embedded point is not the scalar\'s');
  }
  return { scalar, point };
}

// The keys of a vector file: a key with a seed is expanded by the page's expandSeed; another is built from the
// two halves the file gives. Either way its public key and that key's hash are computed, then compared.
function ownKeys(doc) {
  const keys = {};
  const checked = run('keys', withIds(doc.keys), (k) => {
    let key;
    if (k.seed) {
      const halves = expandSeed(bytes(k.seed));
      if (!same(halves.mlkemSeed, bytes(k.mlkem1024_seed))) return 'ML-KEM seed of the expansion';
      if (!same(halves.scalar, bytes(k.p384_scalar))) return 'P-384 scalar of the expansion';
      key = keyFromSeed(bytes(k.seed));
    } else {
      key = keyFromHalves(bytes(k.mlkem1024_seed), bytes(k.p384_scalar));
    }
    keys[k.name] = key;
    if (!same(key.publicKey, bytes(k.public_key))) return 'public key';
    if (!same(sha384(key.publicKey), bytes(k.public_key_sha384))) return 'public key hash';
    return null;
  });
  return { keys, checked };
}

function withIds(list) {
  const out = [];
  for (const c of list) out.push({ ...c, id: c.name });
  return out;
}

async function runAsync(name, cases, check) {
  const failures = [];
  for (const c of cases) {
    try {
      const why = await check(c);
      if (why) failures.push(`${c.id}: ${why}`);
    } catch (e) {
      failures.push(`${c.id}: threw ${e.message}`);
    }
  }
  return { count: cases.length, failures };
}

function wrapsV3() {
  const doc = readJson('hybrid-wrap-v3.json', WRAPS_V3);
  const { keys, checked } = ownKeys(doc);
  const classical = {};
  for (const k of doc.classical_keys) classical[k.name] = k;
  const teamKeysFromSeeds = [];
  const opened = run('wraps', withIds(doc.cases), (c) => {
    const kind = WRAP_KINDS[c.kind];
    if (!kind) return `no wrap of kind ${c.kind}`;
    if (c.label !== kind.label || suiteId(c.suite) !== kind.suite || c.purpose !== kind.purpose) {
      return 'label, suite or purpose differ from the document';
    }
    const key = keys[c.recipient_key];
    const head = header(kind.purpose, kind.suite);
    if (!same(head, bytes(c.header))) return 'header';
    const context = wrapContext(kind, c.context, key.publicKey);
    if (!same(context, bytes(c.context_bytes))) return 'context';
    if (!same(sha384(context), bytes(c.context_sha384))) return 'context hash';
    const info = infoFor(kind.label, context);
    if (info.length !== 1 + kind.label.length + 48 || !same(info, bytes(c.info))) return 'info';
    const wrap = bytes(c.wrap);
    if (wrap.length !== c.wrap_length) return 'wrap length';
    if (!same(wrap.slice(0, HEAD), head)) return 'header on the wire';
    const o = openSealed(key, wrap.slice(HEAD), info);
    if (!same(o.ssPq, bytes(c.ss_pq))) return 'ss_pq';
    if (!same(o.ssT, bytes(c.ss_t))) return 'ss_t';
    if (!same(o.sharedSecret, bytes(c.shared_secret))) return 'shared secret';
    if (!same(o.key, bytes(c.key))) return 'key';
    if (!same(o.baseNonce, bytes(c.base_nonce))) return 'base nonce';
    if (!same(o.plaintext, bytes(c.plaintext))) return 'plaintext';
    // What section 8 asks of each plaintext.
    if (c.kind === 'linktoken') {
      if (o.plaintext.length < 1 || o.plaintext.length > 6503) return 'link token length';
      if (same(o.plaintext.slice(0, 3), [0xef, 0xbb, 0xbf])) return 'link token begins with a byte-order mark';
      new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(o.plaintext);
      return null;
    }
    if (c.kind !== 'teampriv') return o.plaintext.length === 32 ? null : 'not a 32-byte key';
    const records = teamRecords(o.plaintext, c.context.epoch);
    if (records.length !== c.records.length) return 'record count';
    for (let i = 0; i < records.length; i++) {
      const r = records[i];
      const want = c.records[i];
      if (r.suite !== suiteId(want.key_suite_id) || r.generation !== want.generation) return `record ${i} head`;
      if (!same(r.secret, bytes(want.secret))) return `record ${i} secret`;
    }
    const seeds = records.filter((r) => r.suite === KEY_SUITE_HYBRID);
    const pairs = records.filter((r) => r.suite === KEY_SUITE_P384);
    if (seeds.length !== 1 || seeds[0].secret.length !== 32) return 'not one 32-byte hybrid team seed';
    if (pairs.length !== 1) return 'not one classical team key';
    const own = classicalKey(pairs[0].secret);
    const named = classical[c.classical_key];
    if (!same(own.scalar, bytes(named.p384_scalar)) || !same(own.point, bytes(named.public_key))) {
      return 'the classical record is not the named classical team key';
    }
    // The seed record, expanded here, gives the public key of the team key the case names.
    if (same(keyFromSeed(seeds[0].secret).publicKey, keys[c.team_key].publicKey)) teamKeysFromSeeds.push(c.name);
    else return 'the seed record gives another team key';
    return null;
  });
  opened.team_keys_from_seeds = teamKeysFromSeeds;
  return { hybrid_wrap_v3_keys: checked, hybrid_wrap_v3: opened };
}

async function registration() {
  const doc = readJson('pq-registration-v1.json', REGISTRATION);
  const refusals = readJson('pq-registration-v1-refusals.json', REGISTRATION);
  const { keys, checked } = ownKeys(doc);
  const pops = withIds(doc.cases.filter((c) => c.kind === 'pop'));
  const pop = await runAsync('pop', pops, async (c) => {
    if (c.label !== POP_LABEL || suiteId(c.proof_suite) !== PROOF_SUITE || suiteId(c.key_suite) !== KEY_SUITE_HYBRID) {
      return 'label or suites differ from the document';
    }
    const key = keys[c.recipient_key];
    const parts = popFields(c, key.publicKey);
    if (parts.length !== c.context_fields.length) return 'field count';
    for (let i = 0; i < parts.length; i++) {
      if (!same(parts[i], bytes(c.context_fields[i].hex))) return `field ${i + 1}, ${c.context_fields[i].field}`;
    }
    const context = fields(parts);
    if (!same(context, bytes(c.context_bytes))) return 'context';
    if (!same(sha384(context), bytes(c.context_sha384))) return 'context hash';
    const info = infoFor(POP_LABEL, context);
    if (info.length !== 58 || !same(info, bytes(c.info))) return 'info';
    // The server's KEM output, made again here from the randomness the vector names.
    const e = encapsulate(key.publicKey, cat(bytes(c.kem.message), bytes(c.kem.one_time_scalar)));
    if (!same(e.enc, bytes(c.enc))) return 'enc from its randomness';
    const sealed = bytes(c.sealed_challenge);
    if (sealed.length !== c.sealed_challenge_length || sealed.length !== ENC + 32 + TAG) return 'sealed length';
    if (!same(sealed.slice(0, ENC), bytes(c.enc))) return 'enc of the seal';
    const o = openSealed(key, sealed, info);
    if (!same(o.ssPq, bytes(c.ss_pq))) return 'ss_pq';
    if (!same(o.ssT, bytes(c.ss_t))) return 'ss_t';
    if (!same(o.sharedSecret, bytes(c.shared_secret)) || !same(e.sharedSecret, o.sharedSecret)) return 'shared secret';
    if (!same(o.key, bytes(c.aead_key))) return 'key';
    if (!same(o.baseNonce, bytes(c.base_nonce))) return 'base nonce';
    if (!same(o.plaintext, bytes(c.challenge))) return 'challenge';
    const answer = await webHmacSha384(o.plaintext, context);
    if (answer.length !== 48 || !same(answer, bytes(c.answer))) return 'answer';
    return null;
  });
  const byName = {};
  for (const c of doc.cases) byName[c.name] = c;
  const notOpened = run('pop-open', withIds(refusals.cases.filter((r) => r.kind === 'pop-open')), (r) => {
    if (r.answer !== 'does-not-open') return `answer ${r.answer}`;
    const sealed = Uint8Array.from(bytes(byName[r.case].sealed_challenge));
    if ('flip_byte_at' in r) sealed[r.flip_byte_at] ^= 0x01;
    const info = infoFor(POP_LABEL, fields(popFields(r.context, keys[r.context.key].publicKey)));
    return throws(() => openSealed(keys[r.opened_with], sealed, info)) ? null : 'opened';
  });
  return { pq_registration_keys: checked, pq_registration_pop: pop, pq_registration_pop_open_refusals: notOpened };
}

// The refusals of hybrid-wrap-v3/ made from its back-filled cases: each read as the call site would, with the
// key, the context and the bytes the refusal names, and each must fail where it says.
function wrapRefusals() {
  const doc = readJson('hybrid-wrap-v3.json', WRAPS_V3);
  const refusals = readJson('hybrid-wrap-v3-refusals.json', WRAPS_V3);
  const { keys } = ownKeys(doc);
  const byName = {};
  for (const c of doc.cases) byName[c.name] = c;
  const backFilled = refusals.cases.filter((r) => /back-filled$/.test(r.case));
  const checked = run('wrap refusals', withIds(backFilled), (r) => {
    if (r.answer !== 'WRAP_FAILED') return `answer ${r.answer}`;
    const base = byName[r.case];
    const kind = WRAP_KINDS[base.kind];
    const key = keys[r.edit.key || base.recipient_key];
    const ctx = { ...base.context, ...(r.edit.context || {}) };
    let wire = Buffer.from(bytes(base.wrap));
    for (const op of r.edit.wire || []) {
      if (op.op === 'truncate') wire = wire.slice(0, op.to);
      else if (op.op === 'append') wire = Buffer.concat([wire, Buffer.from(op.hex, 'hex')]);
      else return `wire op ${op.op}`;
    }
    if (!same(wire.slice(0, HEAD), header(kind.purpose, kind.suite))) return 'header on the wire';
    const info = infoFor(kind.label, wrapContext(kind, ctx, key.publicKey));
    const sealed = Uint8Array.from(wire.slice(HEAD));
    if (r.step === 'open') return throws(() => openSealed(key, sealed, info)) ? null : 'opened';
    if (r.step !== 'plaintext' || !r.edit.team_key) return `step ${r.step}`;
    const o = openSealed(key, sealed, info);
    const seeds = teamRecords(o.plaintext, ctx.epoch).filter((x) => x.suite === KEY_SUITE_HYBRID);
    if (seeds.length !== 1) return 'not one hybrid team seed';
    return same(keyFromSeed(seeds[0].secret).publicKey, keys[r.edit.team_key].publicKey) ?
      'the seed gives the team key it is checked against' : null;
  });
  return { hybrid_wrap_v3_refusals: checked };
}

// ------------------------------------------------------------------------------------------- the fingerprints

const FINGERPRINTS = path.join(ROOT, 'tests/fixtures/crypto/fingerprint-sha384-v1');
const FINGERPRINT_LABEL = 'dv-fingerprint-sha384';
const PERSON_FINGERPRINT_LABEL = 'dv-fingerprint-sha384-person';

// A P-384 point as the format takes one: 97 bytes, 0x04 first, and on the curve (the import refuses one off it).
function checkPoint(point) {
  if (point.length !== POINT || point[0] !== 0x04) throw new Error('a P-384 point here is 97 bytes, uncompressed');
  const b = Buffer.from(point);
  nodeCrypto.createPublicKey({ key: { kty: 'EC', crv: 'P-384', x: b.slice(1, 49).toString('base64url'),
    y: b.slice(49).toString('base64url') }, format: 'jwk' });
  return point;
}

// 0x15 || "dv-fingerprint-sha384" || key_suite_id (2) || length of the public key (4) || public key, the key checked
// as its type is: the uncompressed point for 0x0101; for 0x0102 the 1,665 bytes, whose point is checked and whose
// ML-KEM half noble's encapsulation takes.
function componentFingerprintInput(suite, publicKey) {
  if (suite === KEY_SUITE_P384) {
    checkPoint(publicKey);
  } else if (suite === KEY_SUITE_HYBRID) {
    if (publicKey.length !== EK_PQ + POINT) throw new Error('a hybrid public key is 1,665 bytes');
    checkPoint(publicKey.slice(EK_PQ));
    encapsulate(publicKey, Buffer.alloc(32 + 48, 1));
  } else {
    throw new Error('no fingerprint for this key type');
  }
  const label = Buffer.from(FINGERPRINT_LABEL, 'ascii');
  return cat([label.length], label, u16(suite), u32(publicKey.length), publicKey);
}

// 0x1c || "dv-fingerprint-sha384-person" || count (1) || each component's fingerprint in ascending key_suite_id;
// one component of each key type, the classical key and the hybrid key both.
function personFingerprintInput(components) {
  const ordered = [...components].sort((a, b) => a.suite - b.suite);
  const suites = Array.from(ordered, (c) => c.suite);
  if (new Set(suites).size !== suites.length) throw new Error('one active component of each key type');
  if (!suites.includes(KEY_SUITE_P384) || !suites.includes(KEY_SUITE_HYBRID)) {
    throw new Error('the classical key and the hybrid key together');
  }
  const label = Buffer.from(PERSON_FINGERPRINT_LABEL, 'ascii');
  return cat([label.length], label, [ordered.length],
    ...Array.from(ordered, (c) => sha384(componentFingerprintInput(c.suite, c.publicKey))));
}

function shown(fingerprint) {
  return hex(fingerprint.slice(0, 20)).match(/.{4}/g).join(' ');
}

function fingerprints() {
  const doc = readJson('fingerprint-sha384-v1.json', FINGERPRINTS);
  const registrationDoc = readJson('pq-registration-v1.json', REGISTRATION);
  const { keys } = ownKeys(registrationDoc);
  const keyProof = registrationDoc.cases.find((c) => c.name === 'the identity proof of operation 0x07');
  const sources = {};
  for (const [name, key] of Object.entries(keys)) {
    sources[`pq-registration-v1/pq-registration-v1.json, key "${name}"`] = key.publicKey;
  }
  sources['pq-registration-v1/pq-registration-v1.json, the identity_public_point of the key-proof case'] =
    bytes(keyProof.identity_public_point);
  const parts = {};
  if (doc.labels.component !== FINGERPRINT_LABEL || doc.labels.person !== PERSON_FINGERPRINT_LABEL) {
    throw new Error('the labels differ from the document');
  }
  const components = run('fingerprint components', withIds(doc.components), (c) => {
    const publicKey = bytes(c.public_key);
    if (!(c.from in sources) || !same(sources[c.from], publicKey)) return 'not the public key it is from';
    if (publicKey.length !== c.public_key_length) return 'public key length';
    const input = componentFingerprintInput(suiteId(c.key_suite_id), publicKey);
    if (!same(input.slice(0, bytes(c.input_head).length), bytes(c.input_head))) return 'input head';
    const fingerprint = sha384(input);
    if (!same(fingerprint, bytes(c.fingerprint)) || hex(fingerprint) !== c.column) return 'fingerprint';
    parts[c.name] = { suite: suiteId(c.key_suite_id), publicKey };
    return null;
  });
  const persons = run('fingerprint persons', withIds(doc.persons), (p) => {
    if (p.count !== p.components.length) return 'count';
    const input = personFingerprintInput(Array.from(p.components, (n) => parts[n]));
    if (!same(input, bytes(p.input))) return 'input';
    const fingerprint = sha384(input);
    if (!same(fingerprint, bytes(p.fingerprint)) || hex(fingerprint) !== p.column) return 'fingerprint';
    return shown(fingerprint) === p.shown ? null : 'shown';
  });
  const refused = run('fingerprint refusals', withIds(doc.refusals), (r) => {
    if (r.answer !== 'refused') return `answer ${r.answer}`;
    if (r.kind === 'person') {
      const named = Array.from(r.components, (n) => parts[n]);
      return throws(() => personFingerprintInput(named)) ? null : 'given a fingerprint';
    }
    let publicKey = r.public_key ? bytes(r.public_key) : parts[r.key].publicKey;
    if (r.drop_last) publicKey = publicKey.slice(0, publicKey.length - r.drop_last);
    return throws(() => componentFingerprintInput(suiteId(r.key_suite_id), publicKey)) ? null : 'given a fingerprint';
  });
  return { fingerprint_components: components, fingerprint_persons: persons, fingerprint_refusals: refused };
}

async function own() {
  return { ...wrapsV3(), ...(await registration()), ...wrapRefusals(), ...fingerprints() };
}

// ------------------------------------------------------------------------------------------- operations

function operations(file) {
  const ops = JSON.parse(fs.readFileSync(file, 'utf8'));
  const out = {};
  out.decapsulate = (ops.decapsulate || []).map((o) => ({
    shared_secret: hex(decapsulate(bytes(o.seed), bytes(o.enc))),
  }));
  out.encapsulate = (ops.encapsulate || []).map((o) => {
    const e = encapsulate(bytes(o.public_key));
    return { enc: hex(e.enc), shared_secret: hex(e.sharedSecret) };
  });
  out.open = (ops.open || []).map((o) => {
    const wrap = Buffer.from(bytes(o.wrap));
    const ss = decapsulate(bytes(o.seed), Uint8Array.from(wrap.slice(0, CT_PQ + POINT)));
    const ks = keySchedule(ss, Buffer.from(bytes(o.info)));
    return { plaintext: hex(aeadOpen(ks.key, ks.baseNonce, wrap.slice(CT_PQ + POINT), Buffer.alloc(0))) };
  });
  return out;
}

async function main() {
  if (process.argv[2]) return operations(process.argv[2]);
  const out = published();
  Object.assign(out.sets, await own());
  return out;
}

main().then((out) => process.stdout.write(JSON.stringify(out)), (e) => {
  process.stderr.write(`${e.stack || e}\n`);
  process.exitCode = 1;
});
