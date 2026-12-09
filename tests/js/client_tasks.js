#!/usr/bin/env node
'use strict';

// Harness for the browser's list of client task handlers (static/js/client_tasks.js).
//
//   listed                 print what the shipped script lists: {ok, listed}
//   load <entries-file>    evaluate the script with the lines of that file between its marker lines, as a
//                          browser would load it, and print {ok, listed, found} or {ok: false, error}; `found` is
//                          whether handlerFor finds each listed key and version, and not the next version
//
// The entries name their function `runForTest`, which the harness defines for the script to find.

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SCRIPT = path.resolve(__dirname, '../../static/js/client_tasks.js');
const BEGIN = '// @@ begin client task handlers\n';
const END = '// @@ end client task handlers\n';

function withEntries(entriesText) {
    const source = fs.readFileSync(SCRIPT, 'utf8');
    const head = source.split(BEGIN);
    if (head.length !== 2) throw new Error('the begin marker is not there exactly once');
    const tail = head[1].split(END);
    if (tail.length !== 2) throw new Error('the end marker is not there exactly once');
    return head[0] + BEGIN + entriesText + END + tail[1];
}

function report(ClientTasks) {
    const listed = ClientTasks.listed();
    const found = listed.every(h => ClientTasks.handlerFor(h.key, h.version) !== null
        && typeof ClientTasks.handlerFor(h.key, h.version).run === 'function'
        && ClientTasks.handlerFor(h.key, h.version + 1) === null);
    return { ok: true, listed, found };
}

const [mode, arg] = process.argv.slice(2);

try {
    if (mode === 'listed') {
        process.stdout.write(JSON.stringify(report(require(SCRIPT))));
    } else if (mode === 'load') {
        const sandbox = { module: { exports: {} }, runForTest: () => null };
        vm.runInNewContext(withEntries(fs.readFileSync(arg, 'utf8')), sandbox, { filename: 'client_tasks.js' });
        process.stdout.write(JSON.stringify(report(sandbox.module.exports)));
    } else {
        process.stderr.write(`unknown mode ${mode}\n`);
        process.exit(2);
    }
} catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, error: err && err.message }));
}
