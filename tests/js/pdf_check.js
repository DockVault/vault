#!/usr/bin/env node
'use strict';

// Runs the worker that looks into a PDF (static/js/pdf_check.worker.js, or the file named by PDF_CHECK) under Node.
// Reads one JSON request on stdin and writes one JSON answer on stdout: {"steps": [...]} -> {"results": [...]}
//
//   {"do": "look", "file": b64, "limits": {...}}   the word the check says of the file, the most bytes it asked for at
//                                                  once, and how long it took
//   {"do": "unpack", "how", "data": b64, "with"}   what one kind of packing gives: whether it was well made, and its
//                                                  bytes; `pieces`: how many bytes it is given at a time
//   {"do": "work", "file": b64}                    the same file sent to the worker as the page sends it: every
//                                                  message that came back

const path = require('path');
const SHIPPED = path.join(__dirname, '..', '..', 'static', 'js', 'pdf_check.worker.js');
const PdfCheck = require(process.env.PDF_CHECK || SHIPPED);

const bytes = (b64) => new Uint8Array(Buffer.from(b64, 'base64'));

const steps = {
    look({ file, limits }) {
        const b = bytes(file), start = Date.now();
        let most = 0;
        const read = (from, to) => { most = Math.max(most, to - from); return b.slice(from, to); };
        return { said: PdfCheck.look(b.length, read, limits), most, ms: Date.now() - start };
    },
    unpack({ how, data, pieces, with: more }) {
        const b = bytes(data), out = [];
        let at = 0;
        const feed = new PdfCheck.Feed(() => (at < b.length ? b.subarray(at, at += pieces || b.length) : null));
        const well = PdfCheck[how](feed, (part) => out.push(Buffer.from(part)), more || {});
        return { well, data: Buffer.concat(out).toString('base64') };
    },
    work({ file }) {
        const said = [];
        const scope = {
            FileReaderSync: class { readAsArrayBuffer(part) { return part.buffer.slice(0); } },
            postMessage: (word) => said.push(word),
        };
        const b = bytes(file);
        PdfCheck.start(scope);
        scope.onmessage({ data: { size: b.length, slice: (from, to) => b.slice(from, to) } });
        return { said };
    },
};

let text = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (part) => { text += part; });
process.stdin.on('end', () => {
    process.stdout.write(JSON.stringify({ results: JSON.parse(text).steps.map((step) => steps[step.do](step)) }));
});
