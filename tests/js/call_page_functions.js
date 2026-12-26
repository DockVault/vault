'use strict';

// The functions a call computes with, as the page has them: static/js/call_primitives.js over the page's own
// registry, providers, crypto module and library, each run word for word in a page of its own.
//
//   const page = pageFunctions({ random, subtle, load, suites });
//   page.functions        what the page's scripts find as window.CallPrimitives
//   page.loads            how often the library was asked for
//   page.window           the page
//
// ``random(length)`` stands for the browser's random source, ``subtle`` for its cryptography, ``load`` for the page's
// loader of the library (it gets the real library and answers with what the page is to have), and ``suites`` may change
// the text of the registry before it is read.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { webcrypto, randomBytes } = require('crypto');

const ROOT = path.resolve(__dirname, '../..');
const text = (file) => fs.readFileSync(path.join(ROOT, file), 'utf8');

// The library as a page gets it: a classic script with one global. It finds no random source.
const noble = (() => {
    const page = { TextEncoder, crypto: { getRandomValues() { throw new Error('the library drew randomness'); } } };
    vm.runInNewContext(`${text('static/js/vendor/noble/noble-pq.js')}\nthis.loaded = DockVaultNoble;\n`, page,
        { filename: 'noble-pq.js' });
    return page.loaded;
})();

function pageFunctions({ random, subtle = webcrypto.subtle, load = (library) => library, suites = (all) => all } = {}) {
    const given = random || ((length) => randomBytes(length));
    const out = { loads: 0 };
    const window = {
        TextEncoder, TextDecoder, console: { log() {}, warn() {}, error() {} }, CryptoKey, DOMException,
        // Those of the tests, so that what the page answers is of a type they know.
        Uint8Array, ArrayBuffer,
        crypto: { subtle, getRandomValues(array) { array.set(given(array.length)); return array; } },
        // The page's loader (static/js/app.js) is a function of the page, as here.
        async loadPqLibrary() { out.loads += 1; return load(noble); },
    };
    window.window = window;
    vm.createContext(window);
    vm.runInContext(suites(text('static/js/crypto_suites.js')), window, { filename: 'crypto_suites.js' });
    for (const file of ['crypto_providers.js', 'ecc_crypto.js', 'call_primitives.js']) {
        vm.runInContext(text(`static/js/${file}`), window, { filename: file });
    }
    return Object.assign(out, { window, functions: window.CallPrimitives });
}

module.exports = { pageFunctions, noble };
