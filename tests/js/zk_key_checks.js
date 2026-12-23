#!/usr/bin/env node
'use strict';

// The member-side checks of a zero-knowledge key (static/js/zk_key_checks.js), run with the shipped
// crypto module on real keys.
//
// The key check on the write path is the one client check that stops anything: a member whose key does
// not reproduce the epoch's check cannot upload. So the cases that must NOT stop anyone are tested as
// carefully as the one that must: an epoch made while the server was rolled back (no stored check), an
// answer from an older server, a team vault after its team key changed, an owner's reset. And a key that
// really is another one must stop the write. Each line printed is one case; the Python side reads them.

const path = require('path');
const { webcrypto } = require('crypto');

global.window = { crypto: webcrypto };
global.btoa = s => Buffer.from(s, 'binary').toString('base64');
global.atob = s => Buffer.from(s, 'base64').toString('binary');
const realLog = console.log;
console.error = () => {};
console.warn = () => {};
const ECCCryptoLibrary = require(path.resolve(__dirname, '../../static/js/ecc_crypto.js'));
const Checks = require(path.resolve(__dirname, '../../static/js/zk_key_checks.js'));
const LegacyWriters = require(path.resolve(__dirname, 'legacy_writers.js'));

let failures = 0;
const note = (ok, msg) => {
    if (ok) { realLog('ok   ' + msg); } else { failures += 1; realLog('FAIL ' + msg); }
};

const VAULT = '11111111-2222-4333-8444-555555555555';
const MEMBER = '66666666-7777-4888-9999-aaaaaaaaaaaa';

async function main() {
    const lib = new ECCCryptoLibrary();

    // ------------------------------------------------------------------ direct: the write path
    const dek = await lib.generateVaultDEK();
    const other = await lib.generateVaultDEK();
    const set = { state: 'set', source: 'rotate', dek_check: await lib.dekCheck(dek, VAULT, 3) };
    const verdict = (view, key, epoch = 3) => Checks.writeVerdict(lib, {
        mode: 'direct', vaultId: VAULT, epoch, view, dek: key, isCurrent: true });

    note((await verdict(set, dek)).verdict === Checks.WRITE_OK, 'direct: the key that made the check writes');
    const wrong = await verdict(set, other);
    note(wrong.verdict === Checks.WRITE_MISMATCH && wrong.finding === 'dek_check',
         'direct: a planted wrong key is refused, as a dek_check finding');
    note((await verdict(set, dek, 4)).verdict === Checks.WRITE_MISMATCH,
         'direct: the right key checked at another epoch does not pass');
    note((await verdict({ state: 'missing' }, other)).verdict === Checks.WRITE_UNCHECKED,
         'direct: an epoch rotated while rolled back (no row) never blocks');
    note((await verdict(null, other)).verdict === Checks.WRITE_UNCHECKED,
         'direct: an older server (no key_proof) never blocks');
    note((await verdict({ state: 'set', source: 'rotate' }, other)).verdict === Checks.WRITE_UNCHECKED,
         'direct: a row without a key check never blocks');
    // The stored check compared whole: one that only begins with the key's own check is another value.
    for (const [what, extra] of [['a character more', 'A'], ['four characters more', 'AAAA'],
                                 ['itself twice', set.dek_check]]) {
        const longer = await verdict({ ...set, dek_check: set.dek_check + extra }, dek);
        note(longer.verdict === Checks.WRITE_MISMATCH && longer.finding === 'dek_check',
             `direct: a stored check that only begins with the key's check does not pass (${what})`);
    }
    const shorter = await verdict({ ...set, dek_check: set.dek_check.slice(0, -4) }, dek);
    note(shorter.verdict === Checks.WRITE_MISMATCH, 'direct: a stored check cut short does not pass');
    // An owner's reset: a new epoch with fresh material made with the new key, which every remaining
    // member is given.
    const reset = await lib.generateVaultDEK();
    const resetRow = { state: 'set', source: 'owner_reset', lineage_tag: null,
                       dek_check: (await lib.sealKeyProofKey(reset, VAULT, 5)).dekCheck };
    note((await verdict(resetRow, reset, 5)).verdict === Checks.WRITE_OK,
         "direct: after an owner's reset the new key writes");

    // ------------------------------------------------------------------ team vaults: the team key
    const member = await lib.generateKeypair();
    const teamA = await lib.generateKeypair();
    const teamB = await lib.generateKeypair();
    const pemA = await lib.exportPublicKeyPEM(teamA.publicKey);
    const pemB = await lib.exportPublicKeyPEM(teamB.publicKey);
    const ctx = { vaultId: VAULT, recipientUserId: MEMBER };
    for (const [label, wrap] of [
        ['v2', await lib.wrapTeamPrivateKeyV2(teamB.privateKey, member.publicKey, ctx)],
        ['legacy', await LegacyWriters.wrapPrivateKeyToPublic(teamB.privateKey, member.publicKey)],
    ]) {
        const right = await lib.unwrapTeamPrivateKeyWithCheck(
            wrap.wrappedKey, wrap.ephemeralPublicKey, member.privateKey, ctx, pemB);
        note(right.matchesPublic === true, `${label}: the team key unwrapped is the vault's team key`);
        note(right.privateKey.extractable === false
             && JSON.stringify(right.privateKey.usages) === '["deriveBits"]',
             `${label}: the checked key is derive-only and non-extractable`);
        const swapped = await lib.unwrapTeamPrivateKeyWithCheck(
            wrap.wrappedKey, wrap.ephemeralPublicKey, member.privateKey, ctx, pemA);
        note(swapped.matchesPublic === false, `${label}: a team key that is not the vault's is told apart`);
        const plain = await lib.unwrapPrivateKeyFromWrapped(
            wrap.wrappedKey, wrap.ephemeralPublicKey, member.privateKey, false, ctx);
        note(plain && plain.type === 'private' && !('matchesPublic' in plain),
             `${label}: the unchecked unwrap still returns the key itself`);
    }
    // A stored team public key that cannot be read: the comparison could not run, which is not a mismatch.
    const p256 = await lib._subtle().generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const p256Pem = '-----BEGIN PUBLIC KEY-----\n'
        + Buffer.from(await lib._subtle().exportKey('spki', p256.publicKey)).toString('base64')
        + '\n-----END PUBLIC KEY-----';
    const unreadable = [['a stored team public key that does not parse',
                         '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----'],
                        ['a P-256 key stored as the team key', p256Pem]];
    // What app.js zkGetTeamPrivKey records from the answer (true, false, or null): the module's own mapping.
    const recorded = m => Checks.teamKeyAnswer(m);
    const unreadableCheckWrap = await lib.wrapTeamPrivateKeyV2(teamB.privateKey, member.publicKey, ctx);
    const teamPkcs8 = await lib._subtle().exportKey('pkcs8', teamB.privateKey);
    for (const [what, pem] of unreadable) {
        const out = await lib.unwrapTeamPrivateKeyWithCheck(
            unreadableCheckWrap.wrappedKey, unreadableCheckWrap.ephemeralPublicKey, member.privateKey, ctx, pem);
        note(out.matchesPublic === null, `team: ${what} is a comparison that could not run, not a mismatch`);
        const v = await Checks.writeVerdict(lib, {
            mode: 'hierarchical', vaultId: VAULT, epoch: 7, view: { state: 'team' }, isCurrent: true,
            teamKeyMatches: recorded(out.matchesPublic) });
        note(v.verdict === Checks.WRITE_UNCHECKED, `team: ${what} never blocks a write`);
        note((await lib.teamPrivateKeyMatchesPublic(teamPkcs8, pem)) === false,
             `team: ${what} still fails the yes-or-no comparison closed`);
    }
    // A team private key whose bytes are written oddly. Whoever gave it to the member wrote them, and some engines take
    // what others refuse, so a key that cannot be read must stop a write, and no engine is given such bytes.
    const subtle = lib._subtle();
    const text = bytes => Buffer.from(bytes).toString('hex');
    const order = BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffff'
        + 'c7634d81f4372ddf581a0db248b0a77aecec196accc52973');
    const tlv = (tag, ...parts) => {
        const body = Buffer.concat(parts);
        return Buffer.concat([Buffer.from(body.length < 128 ? [tag, body.length] : [tag, 0x81, body.length]), body]);
    };
    const pointB = Buffer.from(await subtle.exportKey('raw', teamB.publicKey));
    const pkcs8 = (scalar, point = pointB) => tlv(0x30,
        Buffer.from('020100301006072a8648ce3d020106052b81040022', 'hex'),
        tlv(0x04, tlv(0x30, Buffer.from('020101', 'hex'), tlv(0x04, scalar),
                      tlv(0xa1, tlv(0x03, Buffer.from([0]), point)))));
    const scalarOf = async key => Buffer.from((await subtle.exportKey('jwk', key)).d, 'base64url');
    const strangers = await scalarOf(teamA.privateKey);
    const teams = await scalarOf(teamB.privateKey);
    const number = value => Buffer.from(value.toString(16).padStart(96, '0'), 'hex');
    const sealed = async (der) => {
        const t = lib._v2TeamPrivTranscript(VAULT, MEMBER);
        const { bytes, ephemeralPublicKey } = await lib._v2SealBytes('wrap.teampriv', der, member.publicKey, t);
        return [Buffer.from(bytes).toString('base64'), ephemeralPublicKey, member.privateKey];
    };
    const given = [];
    const importKey = subtle.importKey;
    subtle.importKey = function watched(format, data, ...rest) {
        if (format === 'pkcs8') given.push(text(data));
        return importKey.call(subtle, format, data, ...rest);
    };
    for (const [what, der] of [
        ['49 bytes of scalar with something in front', pkcs8(Buffer.concat([Buffer.from([1]), strangers]))],
        ["the vault's own scalar with something in front", pkcs8(Buffer.concat([Buffer.from([1]), teams]))],
        ['no bytes of scalar', pkcs8(Buffer.alloc(0))],
        ["a small scalar and the group's order", pkcs8(number(order + 5n))],
        ["the group's order itself", pkcs8(number(order))],
        ['a scalar of zero', pkcs8(Buffer.alloc(48))],
        ['no private key at all', Buffer.from('nope')],
    ]) {
        note((await lib.compareTeamPrivateKeyToPublic(der, pemB)) === false,
             `team: ${what} is a mismatch, not a check that could not run`);
        for (const [how, open] of [
            ['checked', async () => lib.unwrapTeamPrivateKeyWithCheck(...await sealed(der), ctx, pemB)],
            ['unchecked', async () => lib.unwrapPrivateKeyFromWrapped(...await sealed(der), false, ctx)],
        ]) {
            const code = await open().then(() => 'opened', e => e.code);
            note(code === 'WRAP_FAILED', `team: a wrap that holds ${what} gives no key (${how})`);
        }
        note(!given.includes(text(der)), `team: no engine is given ${what}`);
    }
    // A scalar is read as the number it is, whoever wrote it with more or fewer zeros in front. The engine is only
    // given the form made of that number, so it is the number that was compared.
    for (const [what, der] of [
        ['49 bytes, the first a zero', pkcs8(Buffer.concat([Buffer.from([0]), strangers]))],
        ['47 bytes', pkcs8(strangers.subarray(1))],
        ['one byte', pkcs8(Buffer.from([2]))],
    ]) {
        const out = await lib.unwrapTeamPrivateKeyWithCheck(...await sealed(der), ctx, pemB);
        note(out.matchesPublic === false && (await lib.compareTeamPrivateKeyToPublic(der, pemB)) === false,
             `team: a stranger's scalar in ${what} is a mismatch`);
        note(!given.includes(text(der)), `team: no engine is given a scalar in ${what}`);
    }
    // One honest key in 256 begins with a zero byte. An engine that dropped it, or put one more in front of any key,
    // wrote the key all the same, and the vault opens with it.
    const small = Buffer.concat([Buffer.from([0]), teams.subarray(1)]);
    const kem = lib._crypto().kem('key');
    const smallKey = await kem.privateFromPkcs8(await kem.oneFormOfPkcs8(pkcs8(small)), true, ['deriveBits']);
    const smallPem = await lib.exportPublicKeyPEM(await kem.publicOfPrivate(smallKey));
    const smallDek = await lib.wrapTeamDEKV2(await lib.generateVaultDEK(), await lib.importPublicKeyPEM(smallPem),
        { vaultId: VAULT, dekEpoch: 7 });
    for (const [what, der] of [
        ['without its first zero', pkcs8(small.subarray(1))], ['in full', pkcs8(small)],
        ['with a zero more', pkcs8(Buffer.concat([Buffer.from([0]), small]))],
        ['with three zeros more', pkcs8(Buffer.concat([Buffer.alloc(3), small]))],
    ]) {
        const out = await lib.unwrapTeamPrivateKeyWithCheck(...await sealed(der), ctx, smallPem);
        note(out.matchesPublic === true && (await lib.compareTeamPrivateKeyToPublic(der, smallPem)) === true,
             `team: the team's own key written ${what} is its key`);
        const opened = await lib.unwrapVaultDEK(smallDek.wrappedDEK, smallDek.ephemeralPublicKey, out.privateKey,
            { vaultId: VAULT, dekEpoch: 7, teamMode: true }).then(() => true, () => false);
        note(opened, `team: the vault opens with the team's own key written ${what}`);
    }
    const beside = await lib.unwrapTeamPrivateKeyWithCheck(...await sealed(pkcs8(strangers)), ctx, pemB);
    note(beside.matchesPublic === false, "team: a stranger's scalar beside the vault's public point is a mismatch");
    // The engine given no point of the stranger's choosing still gets the key: the scalar is the vault's own.
    const pointA = Buffer.from(await subtle.exportKey('raw', teamA.publicKey));
    const own = await lib.unwrapTeamPrivateKeyWithCheck(...await sealed(pkcs8(teams, pointA)), ctx, pemB);
    note(own.matchesPublic === true, "team: the vault's own scalar beside another point is the vault's key");
    subtle.importKey = importKey;
    // An engine that fails says nothing about the key: the check could not run, and the write goes on as before.
    const { deriveBits } = subtle;
    subtle.deriveBits = async () => { throw new TypeError('not now'); };
    note((await lib.compareTeamPrivateKeyToPublic(teamPkcs8, pemB)) === null,
         'team: a step of the engine that fails is a check that could not run');
    note((await lib.compareTeamPrivateKeyToPublic(Buffer.from('nope'), unreadable[0][1])) === null,
         'team: with a stored team public key that does not parse, nothing about the private one is said');
    subtle.deriveBits = deriveBits;

    note(recorded(true) === true && recorded(false) === false && recorded(undefined) === null,
         'team: the recorded answer keeps a mismatch a mismatch');
    note([null, undefined, 0, 1, '', 'false', 'true', {}, []].every(v => recorded(v) === null),
         'team: an answer that is neither true nor false is recorded as a comparison that could not run');

    let refused = 'NONE';
    try {
        const wrap = await lib.wrapTeamPrivateKeyV2(teamB.privateKey, member.publicKey, ctx);
        await lib.unwrapTeamPrivateKeyWithCheck(wrap.wrappedKey, wrap.ephemeralPublicKey, member.privateKey, ctx, '');
    } catch (e) { refused = e.code; }
    note(refused === 'INVALID_INPUT', 'a checked unwrap without the public key to check is refused');

    const team = (matches, isCurrent = true) => Checks.writeVerdict(lib, {
        mode: 'hierarchical', vaultId: VAULT, epoch: 7, view: { state: 'team' }, isCurrent,
        teamKeyMatches: matches });
    // After a team rotation the member unwraps the NEW team key and compares it with the NEW public key.
    note((await team(true)).verdict === Checks.WRITE_OK, 'team: after a team rotation the new key writes');
    const teamWrong = await team(false);
    note(teamWrong.verdict === Checks.WRITE_MISMATCH && teamWrong.finding === 'team_key',
         "team: a current team key that is not the vault's is refused, as a team_key finding");
    note((await team(false, false)).verdict === Checks.WRITE_UNCHECKED,
         'team: an older team epoch is never checked against the current public key');
    note((await team(null)).verdict === Checks.WRITE_UNCHECKED, 'team: an uncompared key never blocks');

    // ------------------------------------------------------------------ lineage
    const prev = await lib.generateVaultDEK();
    const next = await lib.sealKeyProofKey(dek, VAULT, 3);
    const directFields = { vaultId: VAULT, prevEpoch: 2, mode: 'direct', nextTeamEpoch: 1,
                           nextVerifierPem: next.publicKeyPem, nextDekCheck: next.dekCheck };
    const tag = await lib.keyLineageTag(prev, directFields);
    const row = (over) => ({ state: 'set', source: 'rotate', public_key: next.publicKeyPem,
                             dek_check: next.dekCheck, lineage_tag: tag, ...over });
    const lineage = (view, prevDek = prev, epoch = 3) => Checks.lineageState(lib, {
        mode: 'direct', vaultId: VAULT, epoch, view, prevDek });
    note(await lineage(row()) === Checks.LINEAGE_VERIFIED, 'lineage: a rotation by a holder of the previous key');
    note(await lineage(row(), other) === Checks.LINEAGE_FAILED, 'lineage: a tag made with another key fails');
    note(await lineage(row({ dek_check: await lib.dekCheck(other, VAULT, 3) })) === Checks.LINEAGE_FAILED,
         'lineage: a tag over other material fails');
    note(await lineage(row({ lineage_tag: null })) === Checks.LINEAGE_FAILED,
         'lineage: a rotation that should carry a tag and does not fails');
    note(await lineage(row({ source: 'owner_reset', lineage_tag: null })) === Checks.LINEAGE_RESET,
         "lineage: an owner's reset without the previous key is told as a reset");
    // A database writer can write such a row too: the key details say what the server records.
    const resetText = Checks.LINEAGE_TEXT[Checks.LINEAGE_RESET];
    note(resetText.startsWith("The server records an owner's reset") && !resetText.includes('The owner reset'),
         'lineage: a reset is told as what the server records, not as what the owner did');
    note(await lineage(row({ source: 'owner_reset' })) === Checks.LINEAGE_VERIFIED,
         "lineage: an owner's reset with the previous key verifies");
    note(await lineage(row({ source: 'bootstrap', lineage_tag: null })) === Checks.LINEAGE_UNVERIFIABLE,
         'lineage: an epoch set up afterwards has nothing to verify');
    note(await lineage({ state: 'missing' }) === Checks.LINEAGE_UNVERIFIABLE,
         'lineage: an epoch rotated while rolled back is not verifiable');
    note(await lineage(null) === Checks.LINEAGE_UNVERIFIABLE, 'lineage: an older server is not verifiable');
    note(await lineage(row(), null) === Checks.LINEAGE_UNVERIFIABLE,
         'lineage: a member who never held the previous key cannot verify');
    note(await lineage(row({ source: 'create', lineage_tag: null })) === Checks.LINEAGE_FAILED,
         'lineage: a later epoch claiming to be the first fails');
    // A tag that would verify, on a row whose source is neither a rotation nor an owner's reset: only those two
    // make a later epoch with a tag, so the row is not one the checks know, and it fails rather than passes.
    for (const source of ['create', 'bootstrap-later', 'proof', '']) {
        note(await lineage(row({ source })) === Checks.LINEAGE_FAILED,
             `lineage: a tag on a row of another source (${source || 'empty'}) fails`);
    }
    note(await lineage(row(), prev, 1) === Checks.LINEAGE_FIRST, "lineage: the first epoch has no previous key");

    // A team vault: the tag binds the team DEK wrap and the team public key of the new epoch.
    const teamWrap = await lib.wrapTeamDEKV2(dek, teamB.publicKey, { vaultId: VAULT, dekEpoch: 3 });
    const teamFields = { vaultId: VAULT, prevEpoch: 2, mode: 'hierarchical', nextTeamEpoch: 2,
                         nextVerifierPem: pemB, nextTeamWrap: teamWrap.wrappedDEK };
    const teamTag = await lib.keyLineageTag(prev, teamFields);
    const teamLineage = (over, wrapB64 = teamWrap.wrappedDEK, teamPem = pemB) => Checks.lineageState(lib, {
        mode: 'hierarchical', vaultId: VAULT, epoch: 3, prevDek: prev, teamEpoch: 2, teamPublicKeyPem: teamPem,
        teamWrap: wrapB64, view: { state: 'team', source: 'rotate', lineage_tag: teamTag, ...over } });
    note(await teamLineage({}) === Checks.LINEAGE_VERIFIED, 'team lineage: a team rotation by a holder verifies');
    const otherWrap = await lib.wrapTeamDEKV2(other, teamB.publicKey, { vaultId: VAULT, dekEpoch: 3 });
    note(await teamLineage({}, otherWrap.wrappedDEK) === Checks.LINEAGE_FAILED,
         'team lineage: a substituted team DEK wrap fails');
    note(await teamLineage({}, teamWrap.wrappedDEK, pemA) === Checks.LINEAGE_FAILED,
         'team lineage: a substituted team key fails');
    note(await teamLineage({ source: null, lineage_tag: null }) === Checks.LINEAGE_UNVERIFIABLE,
         'team lineage: an epoch with no row is not verifiable');

    realLog(failures ? `${failures} FAILED` : 'ALL OK');
    process.exit(failures ? 1 : 0);
}

main().catch(e => { realLog('HARNESS ' + (e && e.stack)); process.exit(2); });
