// Passkeys in the browser: the two WebAuthn ceremonies the vault's passkey routes ask for, with no library.
//
// The server sends the options as WebAuthn Level 3 JSON (under "publicKey") and takes the credential back as Level 3
// JSON. Where the browser has PublicKeyCredential.parseCreationOptionsFromJSON / parseRequestOptionsFromJSON and
// credential.toJSON(), they are used; otherwise the binary fields are converted here (base64url to ArrayBuffer and
// back). Nothing here shows anything or calls the server: the callers in app.js own the page and the requests.
(function () {
    'use strict';

    // Whether this browser and page can use passkeys at all: the API, and a secure context (https, or localhost).
    function supported() {
        return !!(window.PublicKeyCredential && window.isSecureContext && navigator.credentials
            && typeof navigator.credentials.get === 'function');
    }

    // Whether the browser can offer the person's passkeys on the username field (conditional mediation).
    async function conditionalAvailable() {
        if (!supported() || typeof window.PublicKeyCredential.isConditionalMediationAvailable !== 'function') return false;
        try { return !!(await window.PublicKeyCredential.isConditionalMediationAvailable()); } catch (_) { return false; }
    }

    function toBuffer(value) {
        const b64 = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
        const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
        const raw = atob(padded);
        const out = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
        return out.buffer;
    }

    function toBase64url(buffer) {
        if (buffer == null) return null;
        const bytes = buffer instanceof ArrayBuffer ? new Uint8Array(buffer)
            : new Uint8Array(buffer.buffer, buffer.byteOffset || 0, buffer.byteLength);
        let raw = '';
        for (let i = 0; i < bytes.length; i++) raw += String.fromCharCode(bytes[i]);
        return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function withIds(list) {
        return (list || []).map((d) => Object.assign({}, d, { id: toBuffer(d.id) }));
    }

    function creationOptions(json) {
        const P = window.PublicKeyCredential;
        if (P && typeof P.parseCreationOptionsFromJSON === 'function') return P.parseCreationOptionsFromJSON(json);
        return Object.assign({}, json, {
            challenge: toBuffer(json.challenge),
            user: Object.assign({}, json.user, { id: toBuffer(json.user.id) }),
            excludeCredentials: withIds(json.excludeCredentials),
        });
    }

    function requestOptions(json) {
        const P = window.PublicKeyCredential;
        if (P && typeof P.parseRequestOptionsFromJSON === 'function') return P.parseRequestOptionsFromJSON(json);
        return Object.assign({}, json, { challenge: toBuffer(json.challenge), allowCredentials: withIds(json.allowCredentials) });
    }

    // The credential as the Level 3 JSON the server reads.
    function credentialJSON(cred) {
        if (typeof cred.toJSON === 'function') {
            try { return cred.toJSON(); } catch (_) { /* converted below */ }
        }
        const r = cred.response;
        const out = {
            id: cred.id, rawId: toBase64url(cred.rawId), type: cred.type,
            authenticatorAttachment: cred.authenticatorAttachment || null,
            clientExtensionResults: typeof cred.getClientExtensionResults === 'function' ? cred.getClientExtensionResults() : {},
            response: { clientDataJSON: toBase64url(r.clientDataJSON) },
        };
        if (r.attestationObject) {
            out.response.attestationObject = toBase64url(r.attestationObject);
            out.response.transports = typeof r.getTransports === 'function' ? r.getTransports() : [];
        } else {
            out.response.authenticatorData = toBase64url(r.authenticatorData);
            out.response.signature = toBase64url(r.signature);
            out.response.userHandle = r.userHandle ? toBase64url(r.userHandle) : null;
        }
        return out;
    }

    // A browser may open its passkey window only just after a press. Where the vault took long to answer, that press is
    // over, and Safari refuses at once, in the words it has for a person who cancelled. Nobody cancels that fast: the
    // page asks for another press, and what the vault answered waits for it, as asking again would take as long.
    const A_PRESS_LASTS_MS = 1000;
    const AT_ONCE_MS = 500;
    let pressedAt = -Infinity;
    let waiting = null;                     // {place, answer, until}: for the next press at `place`
    ['click', 'keydown'].forEach((kind) => window.addEventListener(kind, (event) => {
        if (event.isTrusted) pressedAt = performance.now();
    }, { capture: true, passive: true }));

    // The browser's own window. `keep`: {place, answer}, what to keep for a press that is asked for again.
    async function ceremony(kind, request, keep) {
        const called = performance.now();
        const late = request.mediation !== 'conditional' && called - pressedAt > A_PRESS_LASTS_MS;
        try { return await navigator.credentials[kind](request); }
        catch (error) {
            const refused = error && error.name === 'NotAllowedError' && !certificateRefused(error);
            if (!late || !refused || performance.now() - called > AT_ONCE_MS) throw error;
            // Not to the last moment: the person still has to press, and to answer the browser.
            if (keep) waiting = { ...keep, until: Date.now() + ((Number(keep.answer.expires_in) || 300) - 30) * 1000 };
            throw Object.assign(new DOMException(`Press again to ${kind === 'create' ? 'make' : 'use'} your passkey.`,
                'NotAllowedError'), { pressAgain: true });
        }
    }

    // What the vault answered at `place` for a press that was over by then: once, and while the vault takes it.
    function kept(place) {
        const had = waiting;
        waiting = null;
        const left = had && had.place === place ? Math.floor((had.until - Date.now()) / 1000) : 0;
        return left > 0 ? { ...had.answer, expires_in: left } : null;
    }

    // Make a passkey from the server's registration options ({publicKey: ...}); answers the credential JSON. `keep`: as
    // for the ceremony.
    async function create(options, { keep } = {}) {
        const cred = await ceremony('create', { publicKey: creationOptions(options.publicKey) }, keep);
        if (!cred) throw new DOMException('No passkey was made.', 'NotAllowedError');
        return credentialJSON(cred);
    }

    // Prove a passkey for the server's request options ({publicKey: ...}). conditional: offer the person's passkeys on
    // the username field (the browser waits until one is chosen; abort it with signal). Answers the credential JSON.
    // `keep`: as for the ceremony.
    async function get(options, { conditional = false, signal, keep } = {}) {
        const request = { publicKey: requestOptions(options.publicKey) };
        if (conditional) request.mediation = 'conditional';
        if (signal) request.signal = signal;
        const cred = await ceremony('get', request, keep);
        if (!cred) throw new DOMException('No passkey was chosen.', 'NotAllowedError');
        return credentialJSON(cred);
    }

    // A browser that refuses passkeys on a page whose certificate it does not trust (Chrome and Edge, on a self-signed
    // certificate that was clicked through) says so as a NotAllowedError that names the certificate.
    function certificateRefused(error) {
        return !!error && error.name === 'NotAllowedError' && /certificate/i.test(error.message || '');
    }

    // Whether an error is the person cancelling (or the browser's own timeout, which it reports the same way) or a
    // ceremony aborted by the page: nothing to show. A refusal for the certificate is not one: it says why. Nor is one
    // for a press that was over: it asks for another.
    function cancelled(error) {
        if (certificateRefused(error) || (error && error.pressAgain)) return false;
        return !!error && (error.name === 'NotAllowedError' || error.name === 'AbortError');
    }

    // The sentence for a ceremony that failed for another reason.
    function failureText(error) {
        if (certificateRefused(error)) {
            return 'Passkeys need this vault\'s certificate to be trusted by this browser. Ask whoever runs the vault '
                + 'for a certificate your browser trusts.';
        }
        if (error && error.pressAgain) return error.message;
        if (error && error.name === 'InvalidStateError') return 'This device already holds a passkey for your account.';
        if (error && error.name === 'SecurityError') return 'Passkeys need this vault opened at its own address over https.';
        if (error && error.name === 'NotSupportedError') return 'This device cannot make a passkey the vault accepts.';
        return 'The passkey did not work. Try again.';
    }

    window.Passkeys = { supported, conditionalAvailable, create, get, kept, cancelled, failureText,
        _codec: { toBuffer, toBase64url, credentialJSON } };
})();
