#!/usr/bin/env node
'use strict';

// Harness for the browser's client tasks (static/js/client_tasks.js): the list of handlers, and the runner.
//
//   listed                 print what the shipped script lists: {ok, listed}
//   load <entries-file>    evaluate the script with the lines of that file between its marker lines, as a
//                          browser would load it, and print {ok, listed, found} or {ok: false, error}; `found` is
//                          whether handlerFor finds each listed key and version, and not the next version
//   scenario <file>        run the scenario module in that file: it exports async ({ClientTasks, ClientTaskViews,
//                          server, flush}) and returns what to print (ClientTaskViews: static/js/client_task_views.js,
//                          loaded without a page, for what it shows as data). Prints {ok, result, console} or
//                          {ok: false, error, console}; `console` is everything written to the console meanwhile
//   bridge <file>          the same, with the vault itself in place of the stand-in: the module gets `request`
//                          (method, path, body) instead of `server`, and each request is one line on stdout,
//                          {"request": [method, path, body]}, answered by one line on stdin, {"status", "data"},
//                          by the test that drives the vault's routes. The result is the last line, as above
//
// The entries name their function `runForTest`, which the harness defines for the script to find.
//
// server(options) is a stand-in for the vault's three routes and the handlers' own, recording every request:
//   options.mine       the answer to GET /client-tasks/mine: {status, data}, a function, or by default
//                      {status: 200, data: {tasks: options.tasks || [], lease_seconds: 120}}
//   options.lease      function (id, body, n) returning the answer to a lease request, else 200 with lease
//                      "L1", "L2" and so on
//   options.progress   function (id, body, n) returning the answer to a report, else 200 with the task as reported
//   options.routes     {"METHOD /path": function (body) returning an answer}, else 200 {}
// Its `requests` lists [method, path, body] in order.

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SCRIPT = path.resolve(__dirname, '../../static/js/client_tasks.js');
const VIEWS = path.resolve(__dirname, '../../static/js/client_task_views.js');
const BEGIN = '// @@ begin client task handlers\n';
const END = '// @@ end client task handlers\n';
const LEASE_PATH = /^\/client-tasks\/([^/]+)\/lease$/;
const PROGRESS_PATH = /^\/client-tasks\/([^/]+)\/progress$/;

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

function server(options) {
    const o = options || {};
    const requests = [];
    let leases = 0;
    let reports = 0;
    async function request(method, url, body) {
        requests.push([method, url, body === undefined ? null : JSON.parse(JSON.stringify(body))]);
        if (method === 'GET' && url === '/client-tasks/mine') {
            if (typeof o.mine === 'function') return o.mine();
            if (o.mine) return o.mine;
            return { status: 200, data: { tasks: o.tasks || [], lease_seconds: 120 } };
        }
        let m = url.match(LEASE_PATH);
        if (method === 'POST' && m) {
            leases += 1;
            if (o.lease) {
                const answer = o.lease(m[1], body, leases);
                if (answer) return answer;
            }
            return { status: 200, data: { lease: body.lease || `L${leases}`, lease_seconds: 120 } };
        }
        m = url.match(PROGRESS_PATH);
        if (method === 'POST' && m) {
            reports += 1;
            if (o.progress) {
                const answer = o.progress(m[1], body, reports);
                if (answer) return answer;
            }
            return { status: 200, data: { mismatch: false, dropped_to_background: false,
                task: { state: body.state, items_done: body.items_done, items_total: body.items_total } } };
        }
        const handler = (o.routes || {})[`${method} ${url}`];
        if (handler) return handler(body);
        return { status: 200, data: {} };
    }
    return { request, requests };
}

const flush = () => new Promise((resolve) => setImmediate(resolve));

// The bridge's requests: one line out, one line back, in order.
function bridged() {
    const waiting = [];
    let buffered = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
        buffered += chunk;
        let at = buffered.indexOf('\n');
        while (at >= 0) {
            const line = buffered.slice(0, at);
            buffered = buffered.slice(at + 1);
            const next = waiting.shift();
            if (next) next(JSON.parse(line));
            at = buffered.indexOf('\n');
        }
    });
    return (method, url, body) => new Promise((resolve) => {
        waiting.push(resolve);
        process.stdout.write(`${JSON.stringify({ request: [method, url, body === undefined ? null : body] })}\n`);
    });
}

const [mode, arg] = process.argv.slice(2);
const written = [];
for (const level of ['log', 'info', 'warn', 'error', 'debug']) {
    console[level] = (...args) => { written.push([level, Array.from(args, String).join(' ')]); };
}

(async () => {
    try {
        if (mode === 'listed') {
            process.stdout.write(JSON.stringify(report(require(SCRIPT))));
        } else if (mode === 'load') {
            const sandbox = { module: { exports: {} }, runForTest: () => null };
            vm.runInNewContext(withEntries(fs.readFileSync(arg, 'utf8')), sandbox, { filename: 'client_tasks.js' });
            process.stdout.write(JSON.stringify(report(sandbox.module.exports)));
        } else if (mode === 'scenario') {
            const ClientTasks = require(SCRIPT);
            const scenario = require(path.resolve(arg));
            const ClientTaskViews = require(VIEWS);
            const result = await scenario({ ClientTasks, ClientTaskViews, server, flush });
            process.stdout.write(JSON.stringify({ ok: true, result, console: written }));
        } else if (mode === 'bridge') {
            const ClientTasks = require(SCRIPT);
            const scenario = require(path.resolve(arg));
            const ClientTaskViews = require(VIEWS);
            const result = await scenario({ ClientTasks, ClientTaskViews, request: bridged(), flush });
            process.stdout.write(`${JSON.stringify({ ok: true, result, console: written })}\n`);
            process.exit(0);
        } else {
            process.stderr.write(`unknown mode ${mode}\n`);
            process.exit(2);
        }
    } catch (err) {
        const failed = { ok: false, error: err && err.message };
        if (mode === 'scenario' || mode === 'bridge') failed.console = written;
        process.stdout.write(`${JSON.stringify(failed)}\n`);
        if (mode === 'bridge') process.exit(0);
    }
})();
