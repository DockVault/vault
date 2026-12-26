"""A passkey reader for the page tests in Firefox and in Safari's engine.

Chromium has one of its own for tests (the DevTools' virtual authenticator); the other two have none. There the page's
navigator.credentials goes to a software reader here (tests/_webauthn_softauth.py), and all of the vault's own page code
runs in that browser as it is.

What this does not prove: the browsers' own windows, nor Safari's rule that a passkey may only be asked for right after
a press. A look on a real iPhone and a real Mac is still needed.

knows_passkeys(context)  the pages of this context are in a browser that knows passkeys, and hold no reader yet.
session(page)            what the tests say "WebAuthn.*" to: Chromium's own, or the same few words for the reader here.
"""
import json

from playwright.sync_api import Error, Page

from _webauthn_softauth import SoftAuthenticator

# Playwright gives Safari's engine a stand-in for PublicKeyCredential that says no to everything. In its place stands
# Safari's older shape, with no JSON helpers of its own. The scripts of a context run before those of its pages.
_KNOWS = """(() => {
    if (!window.PublicKeyCredential || !window.PublicKeyCredential.prototype) {
        window.PublicKeyCredential = class PublicKeyCredential {};
        PublicKeyCredential.isConditionalMediationAvailable = async () => true;
        window.__olderShape = true;
    }
    if (!navigator.credentials) Object.defineProperty(navigator, 'credentials', { value: {}, configurable: true });
    if (typeof navigator.credentials.get !== 'function') navigator.credentials.get = async () => null;
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => false;
})();"""

_READER = """(() => {
    const NUMBER = %(number)s, BUILT_IN = %(built_in)s;
    if (!window.PublicKeyCredential || window.__reader === NUMBER) return;
    window.__reader = NUMBER;
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => BUILT_IN;
    const text = (bytes) => {
        const all = bytes instanceof ArrayBuffer ? new Uint8Array(bytes)
            : new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        return btoa(Array.from(all, (byte) => String.fromCharCode(byte)).join(''))
            .replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
    };
    const bytes = (value) => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')
        + '='.repeat((4 - value.length %% 4) %% 4)), (one) => one.charCodeAt(0)).buffer;
    const ids = (list) => Array.from(list || [], (one) => ({ type: one.type, id: text(one.id) }));
    const ask = async (what, request) => {
        const key = request.publicKey, signal = request.signal;
        if (signal && signal.aborted) throw new DOMException('Aborted', 'AbortError');
        const stopped = new Promise((_, no) => {
            if (signal) signal.addEventListener('abort', () => no(new DOMException('Aborted', 'AbortError')));
        });
        const answer = JSON.parse(await Promise.race([stopped, window.__passkeyReader(JSON.stringify({
            what, reader: NUMBER, origin: location.origin, mediation: request.mediation || '',
            publicKey: { challenge: text(key.challenge), rpId: key.rpId,
                rp: key.rp && { id: key.rp.id, name: key.rp.name },
                user: key.user && { id: text(key.user.id), name: key.user.name },
                exclude: ids(key.excludeCredentials), allow: ids(key.allowCredentials) },
        }))]));
        if (answer.error) throw new DOMException(answer.error, answer.error);
        if (answer.waits) return stopped;                // the offer on the username field, and nothing to offer
        const made = answer.credential, said = made.response, response = { clientDataJSON: bytes(said.clientDataJSON) };
        if (said.attestationObject) {
            response.attestationObject = bytes(said.attestationObject);
            response.getTransports = () => said.transports;
        } else {
            response.authenticatorData = bytes(said.authenticatorData);
            response.signature = bytes(said.signature);
            response.userHandle = said.userHandle ? bytes(said.userHandle) : null;
        }
        const credential = { id: made.id, rawId: bytes(made.rawId), type: made.type, response,
            authenticatorAttachment: made.authenticatorAttachment,
            getClientExtensionResults: () => made.clientExtensionResults };
        if (!window.__olderShape) credential.toJSON = () => made;
        return credential;
    };
    navigator.credentials.create = (request) => ask('create', request);
    navigator.credentials.get = (request) => ask('get', request);
})();"""


def _is_chromium(context) -> bool:
    return context.browser is None or context.browser.browser_type.name == "chromium"


def knows_passkeys(context):
    if not _is_chromium(context):
        context.add_init_script(_KNOWS)


def session(page: Page):
    if _is_chromium(page.context):
        return page.context.new_cdp_session(page)
    knows_passkeys(page.context)
    return _Session(page)


class _Reader:
    """One device and its passkeys, the last made last."""

    def __init__(self, options):
        self.built_in = options.get("transport") == "internal"
        self.verifies = bool(options.get("isUserVerified")) and bool(options.get("hasUserVerification"))
        self.keys = []              # {"site", "person", "id", "key", "used"}
        self.gone = False

    def answer(self, asked):
        key = asked["publicKey"]
        if self.gone or not self.verifies:
            return {"error": "NotAllowedError"}
        return self._makes(asked, key) if asked["what"] == "create" else self._proves(asked, key)

    def _makes(self, asked, key):
        if {one["id"] for one in key["exclude"]} & {one["id"] for one in self.keys}:
            return {"error": "InvalidStateError"}
        device = SoftAuthenticator()
        made = device.make_credential({"publicKey": key}, asked["origin"], transports=["internal"])
        whose = (key["rp"]["id"], key["user"]["id"])
        self.keys = [one for one in self.keys if (one["site"], one["person"]) != whose]        # a device keeps one each
        self.keys.append({"site": whose[0], "person": whose[1], "id": made["id"], "key": device, "used": 0})
        return {"credential": made}

    def _proves(self, asked, key):
        allowed = [one["id"] for one in key["allow"]]
        fit = [one for one in self.keys if one["site"] == key["rpId"] and (not allowed or one["id"] in allowed)]
        if not fit:
            return {"waits": True} if asked["mediation"] == "conditional" else {"error": "NotAllowedError"}
        fit[-1]["used"] += 1
        return {"credential": fit[-1]["key"].get_assertion({"publicKey": key}, asked["origin"],
                                                           sign_count=fit[-1]["used"])}


class _Session:
    """The words of the DevTools' WebAuthn domain that the tests use."""

    def __init__(self, page):
        self.page, self.readers = page, {}

    def send(self, method, params=None):
        return getattr(self, "_" + method.replace("WebAuthn.", ""))(**(params or {}))

    def detach(self):
        pass

    def _enable(self):
        return {}

    def _addVirtualAuthenticator(self, options):
        number = f"reader-{len(self.readers) + 1}"
        reader = self.readers[number] = _Reader(options)
        if len(self.readers) == 1:
            def answers(_source, asked):
                asked = json.loads(asked)
                return json.dumps(self.readers[asked["reader"]].answer(asked))
            self.page.expose_binding("__passkeyReader", answers)
        script = _READER % {"number": json.dumps(number), "built_in": json.dumps(reader.built_in)}
        self.page.add_init_script(script)
        try:
            self.page.evaluate(script)
        except Error:
            pass                    # no page yet: the script comes with the first
        return {"authenticatorId": number}

    def _removeVirtualAuthenticator(self, authenticatorId):
        self.readers[authenticatorId].gone = True
        return {}
