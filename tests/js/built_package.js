'use strict';

// Loaded with `node --require` before a harness of this folder, this answers its require of a served crypto script with
// the same module of the built package @dockvault/crypto (packages/crypto/dist). So the harnesses, their vectors and
// the tests that read their output run on the package as they are. DV_BUILT_PACKAGE names the package's index.js, and
// DV_BUILT_PACKAGE_USED a file that gets a line for every script answered: a run that used the page's own scripts after
// all leaves none.
const fs = require('fs');
const Module = require('module');
const path = require('path');

const EXPORTS = {
    'crypto_suites.js': 'CryptoSuites',
    'crypto_providers.js': 'CryptoProviders',
    'ecc_crypto.js': 'ECCCryptoLibrary',
    'zk_key_checks.js': 'ZkKeyChecks',
    'zk_passphrase.js': 'ZkPassphrase',
};
const SERVED = path.resolve(__dirname, '../../static/js');
const load = Module._load;

Module._load = function (request, parent, isMain) {
    let file = null;
    try { file = Module._resolveFilename(request, parent, isMain); } catch (_) { /* the real load says why */ }
    const name = file && path.dirname(file) === SERVED ? path.basename(file) : null;
    if (!name || !Object.prototype.hasOwnProperty.call(EXPORTS, name)) return load.apply(this, arguments);
    const built = load.call(this, path.resolve(process.env.DV_BUILT_PACKAGE), module, false);
    if (process.env.DV_BUILT_PACKAGE_USED) fs.appendFileSync(process.env.DV_BUILT_PACKAGE_USED, `${name}\n`);
    return built[EXPORTS[name]];
};
