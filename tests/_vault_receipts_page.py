"""What a page test in Node needs of a vault's receipts (static/js/vault-receipts.js): the page's own code for them, and
the server's part, as POST /vaults/{id}/receipts and get_vault do it (app/core/vault_receipts.py).

``RECEIPTS`` is the page's file, and ``KEYS`` the part of app.js that gives a password and reads a refusal. ``GIVES`` is
the stand-in server: ``receiptsFor(password)`` answers a password with receipts for it, ``opensWith(headers, dest)``
says which password the receipt or the password in a request's headers stands for."""
from pathlib import Path

_JS = Path(__file__).resolve().parents[1] / "static" / "js"
_APP = (_JS / "app.js").read_text(encoding="utf-8")
# A stand-in page may have no window and no listeners of its own.
RECEIPTS = """
globalThis.window = globalThis.window || globalThis;
window.addEventListener = window.addEventListener || (() => {});
globalThis.document = globalThis.document || {};
document.addEventListener = document.addEventListener || (() => {});
""" + (_JS / "vault-receipts.js").read_text(encoding="utf-8")
KEYS = _APP[_APP.index("const VAULT_PASSWORD_REFUSED = "):_APP.index("// ---- A list somebody waits for ---")]

GIVES = r"""
let receiptsGiven = 0;
// A receipt here names its kind and the password it was given for; a real one says neither.
const receiptsFor = (password, { minutes = 15, seconds = 12 * 3600, hours = 12 } = {}) => {
    receiptsGiven += 1;
    return { open: `open:${receiptsGiven}:${password}`, open_seconds: seconds, hours,
        stored: minutes ? `stored:${receiptsGiven}:${password}` : null, stored_seconds: minutes ? minutes * 60 : null };
};
const receiptIsFor = (kind, receipt) => {
    const [is, , ...password] = String(receipt || '').split(':');
    return is === kind ? password.join(':') : null;
};
const opensWith = (headers, dest = '') => headers[`X-${dest}Vault-Password`]
    || receiptIsFor('open', headers[`X-${dest}Vault-Receipt`]);
// The answer to an opening for a vault with `password` now: receipts, or {status, body} for a refusal.
const openedWith = (opening, password, how) => {
    if (opening.password) {
        return opening.password === password ? receiptsFor(password, how)
            : { status: 401, body: { detail: 'Invalid vault password' } };
    }
    const was = receiptIsFor('stored', opening.stored);
    return was === password ? receiptsFor(password, how) : { status: 401,
        body: { detail: 'Vault password is required', ...(was ? { reason: 'password_changed' } : {}) } };
};
"""
