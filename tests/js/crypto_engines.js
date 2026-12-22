// What a browser engine does with the page's key files, as one answer. A page that loads crypto_suites.js,
// crypto_providers.js, ecc_crypto.js and this file calls window.check(), which returns a promise of a plain object
// that is safe to write as JSON. It needs no server but one of static files: nothing is fetched, and the keys are
// made here and thrown away. tests/crypto_engine_page.py writes such a page into a folder, and
// tests/test_ui_crypto_engines.py holds the answer.
window.check = async () => {
  const lib = new ECCCryptoLibrary();
  const out = { report: {} };
  const set = CryptoProviders.createSet({ subtle: () => crypto.subtle });
  for (const r of await set.report()) out.report[r.family] = r.result;

  const vaultId = '6f1b2c3d-0000-4000-8000-000000000001';
  const person = async (id) => {
    const pair = await lib.generateKeypair();
    const pem = await lib.exportPublicKeyPEM(pair.publicKey);
    const secret = await lib.exportPrivateKeyPEM(pair.privateKey);
    // Locked with a passphrase, unlocked again, and found to be the account's key.
    const locked = await lib.encryptPrivateKey(secret, 'a passphrase of six words here');
    const opened = await lib.decryptPrivateKey(locked.encrypted, 'a passphrase of six words here', locked.salt,
      locked.iterations);
    return { id, pem, unlocked: opened === secret && await lib.privateKeyMatchesRegisteredPublicKey(opened, pem),
      key: await lib.importPrivateKeyPEM(opened, false) };
  };
  const owner = await person('6f1b2c3d-0000-4000-8000-0000000000aa');
  const member = await person('6f1b2c3d-0000-4000-8000-0000000000bb');
  out.unlocked = [owner.unlocked, member.unlocked];
  out.anothers_key = await lib.privateKeyMatchesRegisteredPublicKey(
    await lib.exportPrivateKeyPEM((await lib.generateKeypair()).privateKey), owner.pem);

  const dek = await lib.generateVaultDEK();
  const check = await lib.dekCheck(dek, vaultId, 1);
  const contextOf = p => ({ vaultId, recipientUserId: p.id, dekEpoch: 1 });
  const share = async p => lib.wrapVaultDEKV2(dek, await lib.importPublicKeyPEM(p.pem), contextOf(p));
  const open = async (wrap, p) => lib.dekCheck(
    await lib.unwrapVaultDEK(wrap.wrappedDEK, wrap.ephemeralPublicKey, p.key, contextOf(p)), vaultId, 1);
  const forMember = await share(member);
  out.owner_opens = (await open(await share(owner), owner)) === check;
  out.member_opens = (await open(forMember, member)) === check;

  const refusal = async (fn) => {
    try { await fn(); return 'accepted'; } catch (e) { return e.code || String(e); }
  };
  const bytes = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  const b64 = raw => btoa(String.fromCharCode(...raw));
  const changed = (raw, at) => { const o = raw.slice(); o[at] ^= 1; return o; };
  out.owner_opens_the_members = await refusal(() => open(forMember, owner));
  // A recipient's key, then a wrap's one-time point, that is no point of the curve.
  const der = bytes(member.pem.replace(/-----[^-]+-----|\s/g, ''));
  out.recipient_off_the_curve = await refusal(() => lib.importPublicKeyPEM(
    '-----BEGIN PUBLIC KEY-----\n' + b64(changed(der, der.length - 1)) + '\n-----END PUBLIC KEY-----'));
  const point = bytes(forMember.ephemeralPublicKey);
  out.one_time_point_off_the_curve = await refusal(() => open(
    { wrappedDEK: forMember.wrappedDEK, ephemeralPublicKey: b64(changed(point, 96)) }, member));

  // The same vault shared with a team: the team's key sealed to a member, the vault's key to the team.
  const team = await lib.generateKeypair();
  const teamPem = await lib.exportPublicKeyPEM(team.publicKey);
  const priv = await lib.wrapTeamPrivateKeyV2(team.privateKey, await lib.importPublicKeyPEM(member.pem),
    { vaultId, recipientUserId: member.id });
  const teamDek = await lib.wrapTeamDEKV2(dek, await lib.importPublicKeyPEM(teamPem), { vaultId, dekEpoch: 1 });
  const got = await lib.unwrapTeamPrivateKeyWithCheck(priv.wrappedKey, priv.ephemeralPublicKey, member.key,
    { vaultId, recipientUserId: member.id }, teamPem);
  out.team_key_is_the_teams = got.matchesPublic;
  out.member_opens_by_team = await lib.dekCheck(await lib.unwrapVaultDEK(teamDek.wrappedDEK,
    teamDek.ephemeralPublicKey, got.privateKey, { vaultId, dekEpoch: 1, teamMode: true }), vaultId, 1) === check;
  return out;
};
