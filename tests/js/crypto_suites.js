#!/usr/bin/env node
'use strict';

// Harness for the browser's reader of the suite registry (static/js/crypto_suites.js).
//
//   view                      print the shipped registry's canonical view
//   parse <cases.json>        parse each {case: data} and print {case: {ok, error, registryError}}
//   load <registry-text-file> evaluate the script with that text in place of its embedded copy, as a
//                             browser would load it, and print {ok, error, registryError, view}
//   frozen                    print whether every part of the shipped view refuses changes
//   order                     print the shipped wrap levels in order, each with its place and the level each of
//                             its suites ranks in
//
// `load` is how a test gives the script a different registry without changing the script: the copy
// sits between two marker lines, and only what is between them is replaced.

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SCRIPT = path.resolve(__dirname, '../../static/js/crypto_suites.js');
const BEGIN = '// @@ begin docs/crypto-suites.json\n';
const END = '// @@ end docs/crypto-suites.json\n';

function outcome(fn) {
    try {
        return { ok: true, value: fn() };
    } catch (err) {
        return {
            ok: false,
            error: err && err.message,
            registryError: Boolean(err && err.isRegistryError === true && err.name === 'RegistryError'),
        };
    }
}

function withCopy(registryText) {
    const source = fs.readFileSync(SCRIPT, 'utf8');
    const head = source.split(BEGIN);
    if (head.length !== 2) throw new Error('the begin marker is not there exactly once');
    const tail = head[1].split(END);
    if (tail.length !== 2) throw new Error('the end marker is not there exactly once');
    return head[0] + BEGIN + registryText + END + tail[1];
}

function load(registryText) {
    const sandbox = { module: { exports: {} } };
    vm.runInNewContext(withCopy(registryText), sandbox, { filename: 'crypto_suites.js' });
    return sandbox.module.exports;
}

const [mode, arg] = process.argv.slice(2);

if (mode === 'view') {
    const CryptoSuites = require(SCRIPT);
    process.stdout.write(JSON.stringify(CryptoSuites.registry.canonical()));
} else if (mode === 'parse') {
    const CryptoSuites = require(SCRIPT);
    const cases = JSON.parse(fs.readFileSync(arg, 'utf8'));
    const out = {};
    for (const [name, data] of Object.entries(cases)) {
        const got = outcome(() => CryptoSuites.parse(data).canonical());
        if (got.ok) delete got.value;
        out[name] = got;
    }
    process.stdout.write(JSON.stringify(out));
} else if (mode === 'load') {
    const got = outcome(() => load(fs.readFileSync(arg, 'utf8')).registry.canonical());
    if (got.ok) {
        got.view = got.value;
        delete got.value;
    }
    process.stdout.write(JSON.stringify(got));
} else if (mode === 'frozen') {
    const CryptoSuites = require(SCRIPT);
    const r = CryptoSuites.registry;
    const s = r.suites[0];
    const attempt = fn => { try { fn(); return true; } catch (_) { return false; } };
    process.stdout.write(JSON.stringify({
        module: Object.isFrozen(CryptoSuites),
        view: Object.isFrozen(r),
        suites: Object.isFrozen(r.suites),
        kinds: Object.isFrozen(r.kinds) && r.kinds.every(Object.isFrozen),
        suite: r.suites.every(Object.isFrozen),
        components: r.suites.every(x => Object.isFrozen(x.components) && x.components.every(Object.isFrozen)),
        params: r.suites.every(x => Object.isFrozen(x.params)),
        source: r.suites.every(x => Object.isFrozen(x.source)),
        pushRefused: !attempt(() => r.suites.push(s)),
        statusRefused: !attempt(() => { s.status = 'disabled'; }) && s.status !== 'disabled',
        wrapOrder: Object.isFrozen(r.wrapOrder) && r.wrapOrder.every(w => Object.isFrozen(w)
            && Object.isFrozen(w.suites)),
    }));
} else if (mode === 'order') {
    const r = require(SCRIPT).registry;
    process.stdout.write(JSON.stringify(r.wrapOrder.map(w => ({
        name: w.name, position: r.wrapPosition(w.name),
        ranked: w.suites.map(name => r.wrapLevelOf(name).name),
    }))));
} else {
    process.stderr.write(`unknown mode ${mode}\n`);
    process.exit(2);
}
