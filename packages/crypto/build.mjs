// Builds @dockvault/crypto from the scripts the web app serves (static/js), which stay the one copy of the code.
//
// Each file is taken word for word into one ES module. Only what makes it a classic script is changed: where it
// finds the file before it (a global of the page, or a CommonJS require) and its CommonJS export at the end. Each of
// those is replaced exactly once, or the build stops, so a change of the sources cannot pass by unseen.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, assemble, replaceOnce, source, vaultVersion } from '../assemble.mjs';

const NAMES = {
    'crypto_suites.js': 'CryptoSuites',
    'crypto_providers.js': 'CryptoProviders',
    'ecc_crypto.js': 'ECCCryptoLibrary',
    'zk_key_checks.js': 'ZkKeyChecks',
    'zk_passphrase.js': 'ZkPassphrase',
};
// How a file finds an earlier one: [the file, the name it asks for, how deep that is indented].
const FINDS = [
    ['crypto_providers.js', 'CryptoSuites', 'crypto_suites.js', '        '],
    ['ecc_crypto.js', 'CryptoProviders', 'crypto_providers.js', '    '],
    ['ecc_crypto.js', 'CryptoSuites', 'crypto_suites.js', '    '],
];

// The library with ML-KEM and SHA-3 (scripts/vendor_noble.py), as the web app serves it. The page fetches it when it
// first needs it; here it is a constant of the module, which is where the crypto file looks.
const LIBRARY = 'DockVaultNoble';
function library() {
    const text = source('static', 'js', 'vendor', 'noble', 'noble-pq.js');
    if (text.split(`\nvar ${LIBRARY} = `).length !== 2) throw new Error(`noble-pq.js does not make ${LIBRARY} once`);
    return `// ---- static/js/vendor/noble/noble-pq.js ----\n${text.trimEnd()}\n`;
}

function body(file) {
    let text = source('static', 'js', file);
    const name = NAMES[file];
    for (const [where, wanted, from, indent] of FINDS) {
        if (where !== file) continue;
        text = replaceOnce(text, `(typeof ${wanted} !== 'undefined')\n${indent}? ${wanted}\n`
            + `${indent}: (typeof require === 'function' ? require('./${from}') : null);`, `${wanted};`, file);
    }
    text = replaceOnce(text, "if (typeof module !== 'undefined' && module.exports) {\n"
        + `    module.exports = ${name};\n}\n`, '', file);
    if (/\brequire\s*\(|\bmodule\.exports\s*=|typeof (?:require|module)\b/.test(text)) {
        throw new Error(`${file} still asks for CommonJS`);
    }
    return `// ---- static/js/${file} ----\n${text.trimEnd()}\n`;
}

const HEAD = `// @dockvault/crypto ${vaultVersion()}: the DockVault web app's own cryptography as an ES module.
// Built from static/js of https://github.com/DockVault/vault at this version; do not edit.
// Copyright The DockVault Authors. Licensed under the Apache License, Version 2.0 (LICENSE).

// What the files below take from a page. The platform's crypto: the page's window where there is one, and the global
// one elsewhere (Node, a worker), looked up at each use.
const window = Object.freeze({
    get crypto() { return (globalThis.window ?? globalThis).crypto; },
});
// The web app asks the server it came from to decompress a compressed P-384 point, with its own session. A package has
// neither, and sends nothing anywhere: a wrap whose ephemeral key is compressed is refused. No writer makes one.
const localStorage = Object.freeze({ getItem: () => null });
const fetch = async () => {
    throw new Error('@dockvault/crypto makes no network request: this wrap holds a compressed point');
};
`;

const TAIL = `// ---- what the package exports ----
const CODES = CRYPTO_ERROR_CODES;
export { ECCCryptoLibrary, CryptoError, CODES, CryptoProviders, CryptoSuites, ZkKeyChecks, ZkPassphrase };
`;

assemble('crypto', {
    'index.js': [HEAD, library(), ...Object.keys(NAMES).map(body), TAIL].join('\n'),
    'index.d.ts': readFileSync(join(ROOT, 'packages', 'crypto', 'types', 'index.d.ts'), 'utf8').replace(/\r\n/g, '\n'),
});
