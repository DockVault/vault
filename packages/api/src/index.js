// @dockvault/api: a small client of a DockVault vault's HTTP API. The operations and their types come from the vault's
// own routes (index.d.ts); this file sends them.

/** A request the vault answered with a status outside 200 to 299. */
export class VaultApiError extends Error {
    constructor(operation, response, body) {
        const detail = body !== null && typeof body === 'object' ? body.detail : undefined;
        super(`${operation}: ${response.status}`);
        this.name = 'VaultApiError';
        this.isVaultApiError = true;
        this.operation = operation;
        this.status = response.status;
        this.headers = response.headers;
        this.body = body;
        this.detail = detail;
        // The vault names some refusals for programs, beside the sentence or in its place: {"detail": "...", "reason":
        // "..."} or {"detail": {"reason": "...", "message": "..."}}. Read in the order the web app reads them in.
        this.reason = [body?.reason, detail?.reason].find(reason => typeof reason === 'string') ?? null;
    }
}

const OPERATION = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\/.*)$/;

function target(operation, path = {}, query = {}) {
    const match = OPERATION.exec(operation);
    if (!match) throw new TypeError(`not an operation: ${JSON.stringify(operation)}`);
    const filled = match[2].replace(/\{([^{}]+)\}/g, (_, declared) => {
        const [name, kind] = declared.split(':');
        const value = path[name];
        if (value === undefined || value === null || value === '') {
            throw new TypeError(`${operation}: the path needs ${name}`);
        }
        const text = String(value);
        const parts = kind === 'path' ? text.split('/') : [text];
        // A URL drops such a segment, encoded or not, and the request would go to another address.
        if (parts.some(part => part === '.' || part === '..')) {
            throw new TypeError(`${operation}: ${name} may not be ${JSON.stringify(text)}`);
        }
        return parts.map(encodeURIComponent).join('/');
    });
    const search = new URLSearchParams();
    for (const [name, value] of Object.entries(query)) {
        for (const one of Array.isArray(value) ? value : [value]) {
            if (one !== undefined && one !== null) search.append(name, String(one));
        }
    }
    const asked = search.toString();
    return { method: match[1], path: asked ? `${filled}?${asked}` : filled };
}

// What fetch sends as it is, with the content type it finds itself.
function sentAsItIs(body) {
    return typeof body === 'string' || body instanceof ArrayBuffer || ArrayBuffer.isView(body)
        || ['FormData', 'Blob', 'URLSearchParams', 'ReadableStream'].some(
            name => typeof globalThis[name] === 'function' && body instanceof globalThis[name]);
}

export function createVaultClient(options) {
    const { baseUrl, token = null, headers: always = {} } = options;
    const send = options.fetch ?? ((...args) => globalThis.fetch(...args));
    const base = new URL(baseUrl);
    if (base.protocol !== 'https:' && base.protocol !== 'http:') throw new TypeError('baseUrl must be http or https');
    if (base.username || base.password || base.search || base.hash) {
        throw new TypeError('baseUrl may not hold a user, a query or a fragment');
    }
    // Not base.href: it keeps a bare ? or # at the end, and every path would land behind it.
    const root = (base.origin + base.pathname).replace(/\/+$/, '');

    async function raw(operation, request = {}) {
        const { method, path } = target(operation, request.path, request.query);
        const headers = new Headers(always);
        for (const [name, value] of Object.entries(request.headers ?? {})) {
            if (value !== undefined && value !== null) headers.set(name, String(value));
        }
        const bearer = typeof token === 'function' ? await token() : token;
        if (bearer && !headers.has('authorization')) headers.set('authorization', `Bearer ${bearer}`);
        let body = request.body;
        if (body !== undefined && !sentAsItIs(body)) {
            body = JSON.stringify(body);
            if (!headers.has('content-type')) headers.set('content-type', 'application/json');
        }
        // A redirect is never followed: the next address would get the token's request without anyone having named it.
        // The one operation that answers with one is a browser's return from a sign-in provider.
        const init = { method, headers, body, signal: request.signal, redirect: 'error' };
        if (typeof ReadableStream === 'function' && body instanceof ReadableStream) init.duplex = 'half';
        return send(root + path, init);
    }

    async function read(operation, response) {
        const text = await response.text();
        if (text === '') return null;
        if (!/^application\/(?:[\w.+-]+\+)?json\b/i.test(response.headers.get('content-type') ?? '')) return text;
        try {
            return JSON.parse(text);
        } catch (cause) {
            // A refusal keeps its status, with the text as it is. An answer cut short must not pass for a whole one.
            if (!response.ok) return text;
            throw new SyntaxError(`${operation}: the answer is not the JSON it says it is`, { cause });
        }
    }

    return Object.freeze({
        raw,
        async call(operation, request) {
            const response = await raw(operation, request);
            const body = await read(operation, response);
            if (!response.ok) throw new VaultApiError(operation, response, body);
            return body;
        },
    });
}
