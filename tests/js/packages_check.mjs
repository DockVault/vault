// What tests/test_shared_packages.py asks of the built packages: `node packages_check.mjs <mode> <index.js>`, JSON out.
import { pathToFileURL } from 'node:url';

const [mode, file] = process.argv.slice(2);
const built = await import(pathToFileURL(file).href);

async function refusal(run) {
    try {
        await run();
        return null;
    } catch (error) {
        return { name: error.name, code: error.code ?? null, transport: error.isTransportError === true,
            message: error.message };
    }
}

const modes = {
    /** The names the crypto package exports, and those of each thing it exports. */
    async names() {
        const own = value => (typeof value === 'function'
            ? Object.getOwnPropertyNames(value.prototype)
                .filter(name => name !== 'constructor' && !name.startsWith('_'))
            : Object.keys(value));
        return Object.fromEntries(Object.entries(built).map(([name, value]) => [name, own(value).sort()]));
    },

    /** The library where no page is: it works, and a wrap that would need the server asks nobody. */
    async alone() {
        const asked = [];
        globalThis.fetch = async (...args) => { asked.push(args); throw new Error('no network in this test'); };
        console.error = () => {};
        const crypto = new built.ECCCryptoLibrary();
        const keys = await crypto.generateKeypair();
        const dek = await crypto.generateVaultDEK();
        const context = { vaultId: '3f2504e0-4f89-41d3-9a0c-0305e82c3301',
            recipientUserId: '9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d', dekEpoch: 1 };
        const wrap = await crypto.wrapVaultDEKV2(dek, keys.publicKey, context);
        const opened = await crypto.unwrapVaultDEK(wrap.wrappedDEK, wrap.ephemeralPublicKey, keys.privateKey, context);
        const raw = async key => Buffer.from(await globalThis.crypto.subtle.exportKey('raw', key)).toString('hex');
        const compressed = Buffer.concat([Buffer.from([2]), Buffer.alloc(48, 1)]).toString('base64');
        return {
            same: await raw(opened) === await raw(dek),
            window: typeof window,
            compressed: await refusal(() => crypto.unwrapVaultDEK(Buffer.alloc(40).toString('base64'), compressed,
                keys.privateKey)),
            asked: asked.length,
        };
    },

    /** What the API client sends, and what it makes of an answer. */
    async client() {
        const sent = [];
        let next = () => new Response('{"ok":true}', { headers: { 'content-type': 'application/json' } });
        const fetch = async (url, init) => {
            const body = typeof init.body === 'string' ? init.body : init.body?.constructor.name ?? null;
            sent.push({ url, method: init.method, headers: Object.fromEntries(init.headers), redirect: init.redirect,
                body });
            return next();
        };
        const client = built.createVaultClient(
            { baseUrl: 'https://v.example/vault/', token: async () => 't0k', fetch });
        const answers = {};
        answers.json = await client.call('GET /vaults/{vault_id}', { path: { vault_id: 'a/b c' },
            query: { limit: 5, tag: ['x', 'y'], none: null, missing: undefined } });
        await client.call('POST /auth/login', { body: { username: 'ada' }, headers: { 'X-One': 1, 'X-None': null } });
        const form = new FormData();
        form.set('files', new Blob(['x']), 'a.txt');
        await client.call('POST /vaults/{vault_id}/files', { path: { vault_id: 'v' }, body: form });
        await client.call('GET /static/{name:path}', { path: { name: 'one/two three' } });
        const own = built.createVaultClient({ baseUrl: 'http://localhost:8000', token: 'mine', fetch,
            headers: { Authorization: 'Bearer given', 'X-Always': 'yes' } });
        await own.call('GET /users/me');
        await built.createVaultClient({ baseUrl: 'http://localhost:8000', fetch }).call('GET /info');
        next = () => new Response(null, { status: 204 });
        answers.empty = await client.call('DELETE /x');
        next = () => new Response('plain', { headers: { 'content-type': 'text/plain' } });
        answers.text = await client.call('GET /x');
        next = () => new Response('{"detail":{"reason":"step-up","message":"m"}}',
            { status: 403, headers: { 'content-type': 'application/problem+json' } });
        try { await client.call('GET /x'); } catch (error) {
            answers.error = { name: error.name, flag: error.isVaultApiError, status: error.status, reason: error.reason,
                operation: error.operation, detail: error.detail, message: error.message };
        }
        answers.raw = (await client.raw('GET /x')).status;
        next = () => new Response('{"ok":tr', { headers: { 'content-type': 'application/json' } });
        try { await client.call('GET /x'); } catch (error) {
            answers.cut = { name: error.name, flag: error.isVaultApiError === true };
        }
        next = () => new Response('{"deta', { status: 502, headers: { 'content-type': 'application/json' } });
        try { await client.call('GET /x'); } catch (error) {
            answers.cutRefusal = { name: error.name, status: error.status, body: error.body };
        }
        next = () => new Response(null);
        const inits = [];
        const seen = built.createVaultClient({ baseUrl: 'http://localhost:8000',
            fetch: async (url, init) => { inits.push(init); return next(); } });
        const stop = new AbortController();
        await seen.call('PUT /x', { body: 'a,b', signal: stop.signal });
        await seen.call('PUT /x', { body: new Blob(['x']).stream() });
        const asIs = { text: inits[0].body, textType: inits[0].headers.get('content-type'),
            signal: inits[0].signal === stop.signal, duplex: inits[1].duplex, noDuplex: inits[0].duplex ?? null };
        const bare = [];
        for (const end of ['?', '#']) {
            await built.createVaultClient({ baseUrl: `https://v.example/vault/${end}`,
                fetch: async url => { bare.push(url); return next(); } }).call('GET /info');
        }
        const before = sent.length;
        const refused = {};
        for (const [name, run] of Object.entries({
            dots: () => client.call('GET /vaults/{vault_id}', { path: { vault_id: '..' } }),
            dot: () => client.call('GET /vaults/{vault_id}', { path: { vault_id: '.' } }),
            search: () => built.createVaultClient({ baseUrl: 'https://v.example/?a=1' }),
            fragment: () => built.createVaultClient({ baseUrl: 'https://v.example/#a' }),
            inside: () => client.call('GET /static/{name:path}', { path: { name: 'a/../b' } }),
            absent: () => client.call('GET /vaults/{vault_id}', {}),
            blank: () => client.call('GET /vaults/{vault_id}', { path: { vault_id: '' } }),
            operation: () => client.call('FETCH /x'),
            scheme: () => built.createVaultClient({ baseUrl: 'ftp://v.example' }),
            user: () => built.createVaultClient({ baseUrl: 'https://u:p@v.example' }),
        })) refused[name] = (await refusal(run))?.name ?? 'accepted';
        return { sent, answers, asIs, bare, refused, sentByRefused: sent.length - before };
    },
};

console.log(JSON.stringify(await modes[mode]()));
