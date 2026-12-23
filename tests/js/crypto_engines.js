// What a browser engine does with the page's key files, as one answer. A page that loads crypto_suites.js,
// crypto_providers.js, ecc_crypto.js, hybrid_wrap_v3.js, vectors.js and this file calls window.check(), which returns
// a promise of a plain object that is safe to write as JSON. It needs no server but one of static files: the one file
// fetched is the library with ML-KEM, by a script tag as the page fetches it, and the keys are made here, or public
// test vectors, and thrown away. tests/crypto_engine_page.py writes such a page into a folder, and
// tests/test_ui_crypto_engines.py holds the answer. All of it is the same in every engine but `engine`, which says
// how this one goes about it and how long it takes.
window.check = async () => {
  const lib = new ECCCryptoLibrary();
  const out = { report: {} };
  const engine = { agent: navigator.userAgent, imports: {}, ms: {} };
  const timed = async (name, fn, times = 1) => {
    const from = performance.now();
    let got;
    for (let i = 0; i < times; i++) got = await fn();
    engine.ms[name] = Math.round((performance.now() - from) / times * 10) / 10;
    return got;
  };
  // The library arrives by a script element made from the page's inert one, integrity value and all.
  const library = () => new Promise((resolve, reject) => {
    const inert = document.getElementById('pq-library').content.querySelector('script');
    const script = document.createElement('script');
    script.src = inert.src;
    script.integrity = inert.integrity;
    script.onload = () => resolve(DockVaultNoble);
    script.onerror = () => reject(new Error('the library did not load'));
    document.head.append(script);
  });
  out.library_waits = typeof DockVaultNoble === 'undefined';
  const noble = await timed('the library loads', library);
  const set = CryptoProviders.createSet({ subtle: () => crypto.subtle, pq: async () => noble });
  const hybrid = await timed('the hybrid key type checks itself', () => set.hybridKem('key.hybrid').ready());
  for (const r of await set.report()) out.report[r.name] = r.result;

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
  const hex = text => Uint8Array.from(text.match(/../g), pair => parseInt(pair, 16));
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

  // A private key with the sender's scalar and somebody else's public point: the team's, then the account's own. Some
  // engines take it and give that point back, so it would pass for the key it is not.
  const mixed = async (pem) => {
    const form = new Uint8Array(await crypto.subtle.exportKey('pkcs8', (await lib.generateKeypair()).privateKey));
    form.set(bytes(pem.replace(/-----[^-]+-----|\s/g, '')).subarray(-97), form.length - 97);
    return form;
  };
  out.mixed_team_key = (await lib.compareTeamPrivateKeyToPublic(await mixed(teamPem), teamPem)) === true;
  out.mixed_account_key = await lib.privateKeyMatchesRegisteredPublicKey(
    '-----BEGIN PRIVATE KEY-----\n' + b64(await mixed(owner.pem)) + '\n-----END PRIVATE KEY-----', owner.pem);

  // A stranger's team key whose bytes are written oddly, beside the team's public point. Some engines take a scalar of
  // 47 or 49 bytes, others one that is not below the group's order, so the page reads the scalar itself: none is taken
  // for the team's.
  const { odd } = VECTORS.scalars;
  const teamPoint = bytes(teamPem.replace(/-----[^-]+-----|\s/g, '')).subarray(-97);
  out.odd_team_keys = {};
  const taken = async (form, pem) => {
    const wrap = await lib._v2SealBytes('wrap.teampriv', form, await lib.importPublicKeyPEM(member.pem),
      lib._v2TeamPrivTranscript(vaultId, member.id));
    return [await lib.compareTeamPrivateKeyToPublic(form, pem), await lib.unwrapTeamPrivateKeyWithCheck(
      b64(wrap.bytes), wrap.ephemeralPublicKey, member.key, { vaultId, recipientUserId: member.id }, pem)
      .then(got => got.matchesPublic, e => e.code || String(e))];
  };
  for (const [name, [before, scalar, between]] of Object.entries(odd)) {
    out.odd_team_keys[name] = await taken(
      Uint8Array.from([...hex(before + scalar + between), ...teamPoint]), teamPem);
  }
  // An honest key whose scalar begins with a zero byte, from an engine that wrote it without: it is the team's.
  const [short, shortPoint] = VECTORS.scalars.short;
  out.short_team_key = await taken(hex(short), await lib.exportPublicKeyPEM(await crypto.subtle.importKey('raw',
    hex(shortPoint), { name: 'ECDH', namedCurve: 'P-384' }, true, [])));

  // The public point of a private scalar, which no engine gives. Each key goes in with another key's point beside
  // it, or with none, and comes out with its own.
  const toHex = raw => Array.from(new Uint8Array(raw), byte => byte.toString(16).padStart(2, '0')).join('');
  const { points, bare, with_point: whole, generator, off_curve: offCurve } = VECTORS.scalars;
  out.points = {};
  await timed('the point of a scalar', async () => {
    for (const [name, scalar] of Object.entries(points)) {
      const form = await hybrid.classicalToPkcs8(hex(bare + scalar));
      out.points[name] = toHex(form.subarray(form.length - 97));
    }
  });
  engine.ms['the point of a scalar'] /= Object.keys(points).length;

  // What this engine does with a private key whose public point is missing or another key's.
  const ecdh = { name: 'ECDH', namedCurve: 'P-384' };
  const scalar = Object.values(points)[0];
  const own = Object.values(out.points)[0];
  const { subtle } = crypto;
  const forms = {
    'no point': hex(bare + scalar), 'its own point': hex(whole[0] + scalar + whole[1] + own),
    'another point': hex(whole[0] + scalar + whole[1] + generator),
  };
  for (const [name, der] of Object.entries(forms)) {
    try {
      const { x, y } = await subtle.exportKey('jwk', await subtle.importKey('pkcs8', der, ecdh, true, ['deriveBits']));
      const point = '04' + toHex(bytes(x.replace(/-/g, '+').replace(/_/g, '/')))
        + toHex(bytes(y.replace(/-/g, '+').replace(/_/g, '/')));
      engine.imports[name] = point === own ? 'taken, and its own point given'
        : (point === generator ? 'taken, and the wrong point given' : 'taken, and some other point given');
    } catch (error) {
      engine.imports[name] = `refused (${error.name})`;
    }
  }
  try {
    await subtle.importKey('raw', hex(offCurve), ecdh, false, []);
    engine.imports['a public point off the curve'] = 'taken';
  } catch (error) {
    engine.imports['a public point off the curve'] = `refused (${error.name})`;
  }

  // The hybrid key type: a new key, a secret sent to it and opened, and nothing opened by another key.
  const draw = n => crypto.getRandomValues(new Uint8Array(n));
  const mine = await timed('a new hybrid key', () => hybrid.generate(draw), 4);
  const another = await hybrid.generate(draw);
  const recipient = await hybrid.publicOf(mine);
  const sent = await timed('a secret is sent', () => hybrid.encapsulate(recipient, draw), 4);
  const opened = await timed('a secret is opened', () => hybrid.decapsulate(mine, sent.kemOutput), 4);
  out.hybrid = {
    lengths: [recipient.length, sent.kemOutput.length, sent.shared.length],
    opened: toHex(opened) === toHex(sent.shared),
    by_another: toHex(await hybrid.decapsulate(another, sent.kemOutput)) === toHex(sent.shared),
    key_from_its_seed: toHex(await hybrid.publicOf(await hybrid.keyFromSeed(await hybrid.seedOf(mine))))
      === toHex(recipient),
  };
  // The reader and the writer of version-3 key wraps over the frozen vectors, as Node runs them. The wraps written
  // are new each time; they go with what is told of the engine, for another implementation to open.
  out.version_3 = await timed('the version-3 vectors', () => hybridWrapV3({
    Library: ECCCryptoLibrary, noble, subtle, vectors: VECTORS.wraps, refusals: VECTORS.refusals,
    fingerprints: VECTORS.fingerprints }));
  engine.sealed = out.version_3.sealed;
  delete out.version_3.sealed;
  out.engine = engine;
  return out;
};
