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
// for each set, { count, failures }. Each failure names its case and what differed.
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
const bytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
// noble takes a Uint8Array and refuses a Buffer, so what is joined with Buffer.concat is copied back.
const cat = (...parts) => Uint8Array.from(Buffer.concat(parts.map((x) => Buffer.from(x))));
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

function readJson(name) {
  let data = fs.readFileSync(path.join(PUBLISHED, name));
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

function keyFromSeed(seed) {
  const { mlkemSeed, scalar } = expandSeed(seed);
  const pq = noble.ml_kem1024.keygen(mlkemSeed);
  const point = p384Point(scalar);
  return { pq, scalar, point, publicKey: cat(pq.publicKey, point) };
}

function combine(ssPq, ssT, ctT, ekT) {
  return noble.sha3_256(cat(ssPq, ssT, ctT, ekT, LABEL));
}

function decapsulate(seed, enc) {
  if (enc.length !== CT_PQ + POINT) throw new Error('a KEM output is 1,665 bytes');
  const key = keyFromSeed(seed);
  const ctT = enc.slice(CT_PQ);
  const ssPq = noble.ml_kem1024.decapsulate(enc.slice(0, CT_PQ), key.pq.secretKey);
  return combine(ssPq, p384Shared(key.scalar, ctT), ctT, key.point);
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

process.stdout.write(JSON.stringify(process.argv[2] ? operations(process.argv[2]) : published()));
