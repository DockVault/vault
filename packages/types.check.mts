// Compiled and never run (npm run typecheck): the packages' types as an app uses them. A line under @ts-expect-error
// must not compile, so a type that has become too loose fails here as one that has become too strict does.
import { createVaultClient, VaultApiError, type RequestOf, type ResponseOf } from '@dockvault/api';
import { CODES, CryptoProviders, CryptoSuites, ECCCryptoLibrary, ZkKeyChecks, ZkPassphrase } from '@dockvault/crypto';

const vault = createVaultClient({ baseUrl: 'https://vault.example.com', token: async () => 'token' });

const signedIn = await vault.call('POST /auth/login', { body: { username: 'ada', password: 'a password' } });
const token: string | null | undefined = signedIn.access_token;
const one = await vault.call('GET /vaults/{vault_id}',
    { path: { vault_id: 'id' }, headers: { 'x-vault-password': 'p' } });
const name: string | null | undefined = one.name;
const sent = new FormData();
await vault.call('POST /vaults/{vault_id}/files', { path: { vault_id: 'id' }, query: { folder_id: null }, body: sent });
await vault.call('GET /users/me');
const chunk = { vault_id: 'id', session_id: 's', chunk_index: 0 };
await vault.call('PUT /vaults/{vault_id}/uploads/{session_id}/chunks/{chunk_index}',
    { path: chunk, body: new Uint8Array(3) });
await vault.call('PUT /receivers/{token}/upload-session/{session_id}/chunks/{chunk_index}',
    { path: { token: 't', session_id: 's', chunk_index: 0 }, body: new Blob(['x']) });
await vault.call('POST /vaults/{vault_id}/uploads/{session_id}/complete', { path: chunk });
const download: Response = await vault.raw('GET /vaults/{vault_id}', { path: { vault_id: 'id' } });
const request: RequestOf<'GET /vaults/{vault_id}'> = { path: { vault_id: 'id' } };
const answer: ResponseOf<'GET /vaults/{vault_id}'> = one;
if (new VaultApiError('GET /users/me', download, null).reason === 'x') throw new Error();

// @ts-expect-error no such operation
await vault.call('GET /nothing');
// @ts-expect-error the path is needed
await vault.call('GET /vaults/{vault_id}');
// @ts-expect-error the body is needed
await vault.call('POST /auth/login');
// @ts-expect-error a chunk has bytes
await vault.call('PUT /vaults/{vault_id}/uploads/{session_id}/chunks/{chunk_index}', { path: chunk });
// @ts-expect-error a password is text
await vault.call('POST /auth/login', { body: { username: 'ada', password: 1 } });
// @ts-expect-error an answer without a declared shape is checked before it is read
(await vault.call('PATCH /vaults/{vault_id}', { path: { vault_id: 'id' }, body: {} })).name;

const crypto = new ECCCryptoLibrary();
const keys = await crypto.generateKeypair();
const dek = await crypto.generateVaultDEK();
const wrap = await crypto.wrapVaultDEKV2(dek, keys.publicKey, { vaultId: 'v', recipientUserId: 'u', dekEpoch: 1 });
await crypto.unwrapVaultDEK(wrap.wrappedDEK, wrap.ephemeralPublicKey, keys.privateKey);
await crypto.unwrapVaultDEK(wrap.wrappedDEK, wrap.ephemeralPublicKey, keys.privateKey,
    { vaultId: 'v', dekEpoch: 1, teamMode: true });
const code: 'AUTH_FAILED' = CODES.AUTH_FAILED;
const verdict = await ZkKeyChecks.writeVerdict(crypto, { mode: 'direct', dek, vaultId: 'v', epoch: 1 });
if (verdict.verdict === ZkKeyChecks.WRITE_MISMATCH) throw new Error(verdict.finding);
const refused: string | null = ZkPassphrase.problem('too short');
const reports = await CryptoProviders.createSet({
    subtle: () => globalThis.crypto.subtle, unavailable: operation => new Error(operation),
}).report();
const passed: boolean = reports.every(report => report.result === 'passed') && CryptoSuites.registry.suites.length > 0;
const same: boolean | null = await crypto.compareTeamPrivateKeyToPublic(new Uint8Array(1), 'pem');
crypto.refuseNewerContent(new Uint8Array(8));
await crypto.encryptFile(new DataView(new ArrayBuffer(1)), dek);
const envelope = crypto.parsePrivateEnvelope('{}');
if (envelope.format === 'v2') envelope.binary; else envelope.salt;

// @ts-expect-error a wrap of version 2 is bound to its recipient
await crypto.wrapVaultDEKV2(dek, keys.publicKey, { vaultId: 'v', dekEpoch: 1 });
// @ts-expect-error a wrap to a team is opened as one: without teamMode it is refused as one of another purpose
await crypto.unwrapVaultDEK(wrap.wrappedDEK, wrap.ephemeralPublicKey, keys.privateKey, { vaultId: 'v', dekEpoch: 1 });
// @ts-expect-error null when the comparison could not be made, which is not "no"
const certain: boolean = await crypto.compareTeamPrivateKeyToPublic(new Uint8Array(1), 'pem');
// @ts-expect-error a DataView would be read as other bytes, and the check left out
await crypto.compareTeamPrivateKeyToPublic(new DataView(new ArrayBuffer(1)), 'pem');
// @ts-expect-error the same, and an intact file called damaged
await crypto.decryptFile(new Uint16Array(1), dek);
// @ts-expect-error a name belongs to an object
await crypto.encryptName('n', dek, 'v', 'name', 1);

export { token, name, request, answer, code, refused, passed, same, certain };
