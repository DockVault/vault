#!/usr/bin/env node
'use strict';

// Reading a version-2 file a record at a time, in any order, against the frozen files.
//
// openContentV2 hands records out before the rest was read, so what it must prove first is that the file is whole: its
// last record is opened before it answers. The frozen files say what every record holds; the damaged ones say that
// nothing is handed over from a file that was cut short, made longer, or sealed as another one.

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');

global.window = { crypto: nodeCrypto.webcrypto };
const ECCCryptoLibrary = require(path.resolve(__dirname, '../../static/js/ecc_crypto.js'));

const FIXTURES = path.resolve(__dirname, '../fixtures/crypto/zk-content-v2');
const lib = new ECCCryptoLibrary();
const b64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

async function given(name) {
    const v = JSON.parse(fs.readFileSync(path.join(FIXTURES, `zk-content-v2-${name}.json`), 'utf8'));
    const dek = await nodeCrypto.webcrypto.subtle.importKey(
        'raw', new Uint8Array(Buffer.from(v.inputs.dek_hex, 'hex')), 'AES-GCM', true, ['encrypt', 'decrypt']);
    return {
        dek, stored: b64(v.encoded_b64), plain: b64(v.expected.plaintext_b64), expected: v.expected,
        ctx: { vaultId: v.inputs.vault_id, objectId: v.inputs.object_id, dekEpoch: v.inputs.dek_epoch },
    };
}

// The bytes a request for a range answers with, and which ranges were asked for.
function reader(stored, asked = []) {
    return async (start, end) => { asked.push([start, end]); return stored.slice(start, end); };
}

async function codeOf(run) {
    try { await run(); } catch (e) { return e.code || (e.isTransportError ? 'TRANSPORT' : `uncoded ${e}`); }
    return 'accepted';
}

async function main() {
    const out = { files: {}, refused: {} };
    for (const name of ['empty', 'one-partial-chunk', 'exact-multiple', 'multi-chunk-partial-tail']) {
        const f = await given(name);
        const asked = [];
        const file = await lib.openContentV2(f.stored.length, f.dek, f.ctx, reader(f.stored, asked));
        const last = file.range(file.records - 1);
        const provenFirst = asked.length === 2 && same(asked[1], [last.start, last.end]) && last.end === f.stored.length;
        const parts = [];
        // Backwards, and the middle twice: a piece can be asked for again after a later one was read.
        for (let i = file.records - 1; i >= 0; i--) {
            const { start, end } = file.range(i);
            await file.open(i, f.stored.slice(start, end));
            parts[i] = await file.open(i, f.stored.slice(start, end));
        }
        out.files[name] = {
            records: file.records, totalPlaintext: file.totalPlaintext, provenFirst,
            same: same(Buffer.concat(parts), f.plain) && file.totalPlaintext === f.expected.total_plaintext
                && file.records === f.expected.total_chunks,
        };
    }

    const f = await given('multi-chunk-partial-tail');
    const open = (stored, ctx = f.ctx, dek = f.dek) =>
        lib.openContentV2(stored.length, dek, ctx, reader(stored));
    const flipped = (at) => { const c = f.stored.slice(); c[at] ^= 1; return c; };
    const record = 4096 + 28;
    const file = await open(f.stored);
    const first = f.stored.slice(28, 28 + record);
    const second = f.stored.slice(28 + record, 28 + 2 * record);
    const otherDek = await nodeCrypto.webcrypto.subtle.importKey(
        'raw', new Uint8Array(32).fill(9), 'AES-GCM', true, ['encrypt', 'decrypt']);
    const lost = () => Promise.reject(Object.assign(new Error('gone'), { isTransportError: true }));
    const cases = {
        cut_to_two_records: () => open(f.stored.slice(0, 28 + 2 * record)),
        cut_in_the_last_record: () => open(f.stored.slice(0, f.stored.length - 5)),
        longer: () => open(new Uint8Array([...f.stored, 0])),
        last_record_changed: () => open(flipped(f.stored.length - 1)),
        header_changed: () => open(flipped(20)),
        called_another_version: () => open(flipped(4)),
        called_another_purpose: () => open(flipped(5)),
        something_in_the_unused_bytes: () => open(flipped(7)),
        another_file: () => open(f.stored, { ...f.ctx, objectId: '33333333-3333-4333-8333-333333333333' }),
        another_vault: () => open(f.stored, { ...f.ctx, vaultId: '33333333-3333-4333-8333-333333333333' }),
        another_key: () => open(f.stored, f.ctx, otherDek),
        a_record_in_anothers_place: () => file.open(0, second),
        a_record_changed: () => { const c = first.slice(); c[40] ^= 1; return file.open(0, c); },
        a_record_cut: () => file.open(0, first.slice(0, 100)),
        no_record_of_that_number: () => file.open(3, first),
        not_read: () => lib.openContentV2(f.stored.length, f.dek, f.ctx, lost),
    };
    for (const [name, run] of Object.entries(cases)) out.refused[name] = await codeOf(run);
    process.stdout.write(JSON.stringify(out));
}

main().catch((e) => { console.error(e); process.exit(1); });
