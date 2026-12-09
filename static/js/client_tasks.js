/**
 * The handlers of client tasks this app carries: the changes to stored data that only the person's own
 * browser can make, because only it holds the keys (app/core/client_tasks.py).
 *
 * Each handler is one line between the two marker lines below, in one fixed form:
 *
 *     { key: 'a.task', version: 1, run: runATask },
 *
 * The server reads those lines at its start and refuses to run while a task it knows has no handler here of
 * the same key and version. It reads only that form: a line between the markers written another way (a
 * comment, an entry split over lines) stops the start, so a handler is never counted that is not there.
 *
 * Nothing is listed in this release: no task yet changes stored data in the browser.
 */
'use strict';

const ClientTasks = (() => {
    const KEY = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$/;

    const HANDLERS = [
// @@ begin client task handlers
// @@ end client task handlers
    ];

    const byIdent = Object.create(null);
    for (const entry of HANDLERS) {
        if (!KEY.test(entry.key) || !Number.isInteger(entry.version) || entry.version < 1
            || typeof entry.run !== 'function') {
            throw new Error(`a client task handler is not a key, a version from 1 and a function: ${entry.key}`);
        }
        const ident = `${entry.key}@${entry.version}`;
        if (Object.prototype.hasOwnProperty.call(byIdent, ident)) {
            throw new Error(`the handler for ${entry.key} version ${entry.version} is listed twice`);
        }
        byIdent[ident] = Object.freeze({ key: entry.key, version: entry.version, run: entry.run });
    }

    // The handler of a task's key and version, or null: a task this app does not know is shown as needing
    // a newer app, never as failed.
    function handlerFor(key, version) {
        const ident = `${key}@${version}`;
        return Object.prototype.hasOwnProperty.call(byIdent, ident) ? byIdent[ident] : null;
    }

    // Every key and version listed, for the server to hand only these.
    function listed() {
        const out = [];
        for (const ident of Object.keys(byIdent)) {
            out.push({ key: byIdent[ident].key, version: byIdent[ident].version });
        }
        return out;
    }

    return Object.freeze({ handlerFor, listed });
})();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = ClientTasks;
}
