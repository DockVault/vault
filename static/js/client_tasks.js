/**
 * Client tasks: the changes to stored data that only the person's own browser can make, because only it holds
 * the keys (app/core/client_tasks.py), and the runner that makes them.
 *
 * The handlers. Each is one line between the two marker lines below, in one fixed form:
 *
 *     { key: 'a.task', version: 1, routes: ['PUT /vaults/{vault_id}/a-thing'], run: runATask },
 *
 * `routes` are the only routes the handler may call, each as "METHOD /path" with {names} for the parts that vary;
 * they are the routes of the task's steps on the server, no more and no fewer. The server reads those lines at its
 * start and refuses to run while a task it knows has no handler here of the same key, version and routes. It reads
 * only that form: a line between the markers written another way stops the start, so a handler is never counted
 * that is not there.
 *
 * Listed: the encryption of the notes a person had before they chose it (static/js/notes-takeover.js).
 *
 * The runner. At each sign-in and unlock the app calls ClientTasks.at(): one GET /client-tasks/mine. With nothing
 * listed that is all it does: no other request, nothing shown, nothing written to the console, and a refusal or a
 * failure of that request (an older server answers 404) is let go the same way. For each unit listed it then:
 *
 * - leaves alone a task this app has no handler for: it is "needs-update" (the app needs an update), never failed;
 * - asks first when the task needs the person's yes (trigger "consent") and has none: it is "asking" until
 *   ClientTasks.answer(id, 'now') runs it, or "later" after ClientTasks.answer(id, 'later'), until the next sign-in;
 * - waits, saying for what, while a need is not met here (the key is locked, a capability is missing);
 * - takes the unit's lease, renews it while it runs, and runs the handler from the unit's cursor (whoever last held
 *   the unit's turn wrote it: a handler reads it as untrusted input);
 * - writes each item through ctx.item(): the write, then its read-back, and only when the read-back holds is the old
 *   form given up and the progress reported. A read-back that does not hold stops the task with the code
 *   "readback.failed", the old form kept;
 * - lets the handler call only its declared routes (ctx.call), with no query string, and refuses a body or a
 *   cursor (ctx.progress, ctx.item) that holds PEM text or a private JWK, or a field whose name says it holds a
 *   password or a passphrase, a secret, a seed, a plaintext, a private key or key material. That is a tripwire on
 *   names and forms, not a proof: a handler must still send only what its step needs, and never key material under
 *   another name;
 * - stops quietly, with nothing reported, when a need is met no more (the key was locked): the next unlock on this
 *   page goes on with the same turn;
 * - stops quietly, with nothing reported, when the lease is lost or held by another app (409 lease_lost or
 *   lease_held), and when the vault's keys moved on (409 generation_old: its team generation or its key epoch, which
 *   every step on a vault carries back as listed): the next sign-in takes it again;
 * - keeps the turn's id with the tab (sessionStorage), so that a page that is loaded again goes on with it. A second
 *   tab that has the id too, being a copy of the first, leaves the unit to it while it runs there (navigator.locks);
 * - sends the same request again after the wait the server names, when it says that the account asked too often (429)
 *   or that it is busy or away for a moment (502, 503, 504), and asks more slowly once the account has used more than
 *   its share for such work (SHARE), so that the person's own requests are never the ones refused. So a step may
 *   reach the server twice;
 * - calls it "network", wherever in a step it happens, when no answer came;
 * - looks again by itself, while the session lasts, when a unit's turn was with another app, or when the server could
 *   not be reached or did not take a report: after a turn's length, and then less and less often, and not after three
 *   failures in a row. state().goesOn says whether it does: only then may a view say that work goes on by itself;
 * - reports "waiting" when the handler leaves what is left to the person's answer (ctx.leave): no failure, and the next
 *   run on this page goes on with the same turn;
 * - reports "done" when the handler returns; the server decides whether it is, and a "done" it does not bear out
 *   counts as a failure there, like any other.
 *
 * What it knows is in ClientTasks.state(), and each change of it goes to ClientTasks.subscribe() listeners and to
 * a "dockvault:client-tasks" event on window (its detail the same state), for the views that show it
 * (static/js/client_task_views.js). Each task there says whether it holds the person on the standard view
 * (`blocks`) and, when it does not although it would, why (`dropped`): "update" (the app needs an update),
 * "failures" (it failed three times in a row) or "needs" (a need this person cannot meet here: a capability or a
 * version this app lacks, or an unlock they said they cannot do, ClientTasks.cannotMeet(id)). Nothing ever holds
 * the person for those. An unlock they cannot do is also told to the server ("waiting" with the code
 * "needs.unlocked-key"), which moves the task to the background for them and lists it for the administrators, so
 * the next sign-in does not hold them either. ClientTasks.retry() runs the list again, and ClientTasks.clear()
 * forgets it all at a sign-out.
 */
'use strict';

const ClientTasks = (() => {
    const KEY = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$/;
    const ROUTE = /^(GET|POST|PUT|PATCH|DELETE) (\/[A-Za-z0-9_./{}-]*)$/;
    const ERROR_CODE = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
    const LEASE_SECONDS = 120;
    // How a run keeps to what the server lets an account ask: of its requests a minute it uses this part, the rest is
    // for what the person does meanwhile. Waits come in slices, so that a lock or a sign-out ends them.
    const SHARE = 0.6;
    const SLICE_MS = 1000;
    const PAUSE_SECONDS = 10;       // after a refusal that names no wait
    const AWAY = [502, 503, 504];   // the server is busy, being started again, or not reached by what is in front of it
    const BUSY_MOST = 5;            // times that one request may meet that and go again
    // Stops after which the unit's turn is still this tab's.
    const GOES_ON = ['stopped', 'waiting', 'left'];
    // What a field's name must not say it holds, read word by word ("wrapPassphrase", "private_key"): a word that
    // contains one of the first, or is one of the second, or a private key or key material in two words. A last word
    // that names a size or a count ("plaintext_size") names metadata, which may go.
    const FORBIDDEN_IN_WORD = ['password', 'passwd', 'passphrase', 'secret', 'plaintext', 'privatekey', 'keymaterial'];
    const FORBIDDEN_WORD = ['seed', 'pem', 'plain', 'mnemonic'];
    const FORBIDDEN_PAIR = [['private', 'key'], ['key', 'material']];
    const METADATA_WORD = ['size', 'length', 'len', 'count'];
    // The members of a JWK that hold its private part.
    const JWK_PRIVATE = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'oth'];

    // The notes from before the person chose to encrypt them (static/js/notes-takeover.js).
    async function encryptNotes(ctx) {
        await NotesTakeOver.run(ctx);
    }

    const HANDLERS = [
// @@ begin client task handlers
        { key: 'notes.encrypt', version: 1, routes: ['GET /notes', 'PUT /notes/{note_id}/beside', 'GET /notes/{note_id}/beside', 'POST /notes/{note_id}/beside/confirm'], run: encryptNotes },
// @@ end client task handlers
    ];

    // A route's path as a pattern: each {name} stands for one path segment.
    function routePattern(route) {
        const m = route.match(ROUTE);
        if (!m) return null;
        const parts = m[2].split(/(\{[A-Za-z_][A-Za-z0-9_]*\})/);
        let source = '';
        for (const part of parts) {
            if (/^\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(part)) source += '[^/?#]+';
            else source += part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        }
        return { method: m[1], path: new RegExp(`^${source}$`) };
    }

    function index(entries) {
        const byIdent = Object.create(null);
        for (const entry of entries) {
            const routes = Array.isArray(entry.routes) ? entry.routes.slice() : null;
            if (!KEY.test(entry.key) || !Number.isInteger(entry.version) || entry.version < 1
                || typeof entry.run !== 'function' || !routes || !routes.length
                || !routes.every((r) => typeof r === 'string' && routePattern(r))) {
                throw new Error('a client task handler is not a key, a version from 1, its routes and a function: '
                    + `${entry.key}`);
            }
            const ident = `${entry.key}@${entry.version}`;
            if (Object.prototype.hasOwnProperty.call(byIdent, ident)) {
                throw new Error(`the handler for ${entry.key} version ${entry.version} is listed twice`);
            }
            byIdent[ident] = Object.freeze({
                key: entry.key, version: entry.version, routes: Object.freeze(routes), run: entry.run,
                patterns: Object.freeze(Array.from(routes, routePattern)),
            });
        }
        return byIdent;
    }

    function nameProblem(name) {
        const words = String(name).replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/)
            .filter(Boolean);
        const metadata = words.length > 1 && METADATA_WORD.includes(words[words.length - 1]);
        for (let i = 0; i < words.length; i++) {
            if (metadata && i === words.length - 1) continue;
            const w = words[i];
            if (FORBIDDEN_IN_WORD.some((f) => w.includes(f)) || FORBIDDEN_WORD.includes(w)) {
                if (!metadata) return true;
            }
            if (FORBIDDEN_PAIR.some(([a, b]) => w === a && words[i + 1] === b)
                && !(metadata && i + 1 === words.length - 1)) return true;
        }
        return false;
    }

    // A body a step may send: a plain JSON object or list whose keys name nothing it must never send, no PEM text
    // and no private JWK. Bare text or bytes are refused: they could be a plaintext. A cursor is read the same way,
    // from below its top (it may be a bare number or text).
    function bodyProblem(value, depth) {
        if (depth === 0 && (typeof value !== 'object' || value === null)) return 'not an object or a list';
        if (depth > 32) return 'too deep';
        if (value === null || typeof value === 'number' || typeof value === 'boolean') return null;
        if (typeof value === 'string') return /-----BEGIN [A-Z ]*-----/.test(value) ? 'a PEM block' : null;
        if (typeof value !== 'object') return `a ${typeof value}`;
        if (Array.isArray(value)) {
            for (const item of value) {
                const problem = bodyProblem(item, depth + 1);
                if (problem) return problem;
            }
            return null;
        }
        const proto = Object.getPrototypeOf(value);
        if (proto !== Object.prototype && proto !== null) return 'not plain data';
        const own = (k) => Object.prototype.hasOwnProperty.call(value, k);
        if (own('kty') && JWK_PRIVATE.some(own)) return 'a private JWK';
        for (const key of Object.keys(value)) {
            if (nameProblem(key)) return `the field ${key}`;
            const problem = bodyProblem(value[key], depth + 1);
            if (problem) return problem;
        }
        return null;
    }

    class Stopped extends Error {
        constructor(status) {
            super(`stopped: ${status}`);
            this.status = status;
        }
    }

    function codeError(code) {
        const err = new Error(code);
        err.code = code;
        return err;
    }

    // What a refusal of the lease or of a report means for the runner: the status the unit shows. Nothing is
    // reported for it.
    function stopStatus(answer) {
        const code = answer && answer.status === 409 && answer.data && answer.data.code;
        if (code === 'lease_lost' || code === 'lease_held') return 'elsewhere';
        if (code === 'generation_old' || code === 'generation_unknown') return 'generation-old';
        // Finished meanwhile: as the server says it finished (an administrator may have cancelled it).
        if (code === 'finished') return FINISHED.includes(answer.data.state) ? answer.data.state : 'done';
        return 'stopped';
    }

    function versionAtLeast(have, want) {
        const a = Array.from(String(have).split('.'), (n) => parseInt(n, 10) || 0);
        const b = Array.from(String(want).split('.'), (n) => parseInt(n, 10) || 0);
        for (let i = 0; i < 3; i++) {
            if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) > (b[i] || 0);
        }
        return true;
    }

    // The first need of `task` not met here, or null.
    function unmetNeed(task, env) {
        for (const need of task.needs || []) {
            if (need === 'online') continue;
            if (need === 'unlocked-key') {
                if (!env.unlocked()) return need;
            } else if (need.startsWith('capability:')) {
                if (!env.capabilities.includes(need.slice('capability:'.length))) return need;
            } else if (need.startsWith('client-version:')) {
                // The web app is served by the server that lists the task: it has no version of its own to compare.
                if (env.clientVersion && !versionAtLeast(env.clientVersion, need.slice('client-version:'.length))) {
                    return need;
                }
            } else {
                return need;
            }
        }
        return null;
    }

    const FINISHED = ['done', 'skipped', 'cancelled'];
    // A blocking task holds the person while it is in one of these; a task asking for a yes holds them too.
    const HOLDS_WHILE = ['pending', 'running', 'waiting', 'failed'];
    // Failures in a row after which a task never holds the person again (the server moves it to the background).
    const MAX_FAILURES = 3;
    // The needs a person can meet in this app: unlock the key, be online.
    const MEETABLE = ['unlocked-key', 'online'];

    function textOf(task) {
        const t = task && typeof task.text === 'object' && task.text ? task.text : {};
        const line = (v) => (typeof v === 'string' ? v : '');
        return { says: line(t.says), why: line(t.why), meanwhile: line(t.meanwhile) };
    }

    // The turns this tab was given, by unit id: in `storage` (a function that gives it), or in the page alone.
    function turnsIn(storage) {
        const KEPT = 'dv-client-task-turns';
        let here = Object.create(null);
        try {
            const kept = storage && JSON.parse(storage().getItem(KEPT));
            for (const [id, lease] of Object.entries(kept || {})) if (typeof lease === 'string') here[id] = lease;
        } catch (_) { /* none, or refused: the page's own */ }
        const keep = () => {
            try {
                if (storage && Object.keys(here).length) storage().setItem(KEPT, JSON.stringify(here));
                else if (storage) storage().removeItem(KEPT);
            } catch (_) { /* the page's own, then */ }
        };
        return {
            get: (id) => here[id] || null,
            set(id, lease) {
                if (lease) here[id] = lease;
                else delete here[id];
                keep();
            },
            clear() { here = Object.create(null); keep(); },
        };
    }

    function createRunner(config) {
        const byIdent = index(config.handlers || []);
        const now = config.now || (() => Date.now());
        const wait = config.wait || ((ms) => new Promise((resolve) => { setTimeout(resolve, ms); }));
        // later(fn, ms) calls fn then and returns what calls it off. Without it nothing is looked at again by itself.
        const later = config.later || null;
        // alone(id, fn): fn() while no other tab of this browser is at the unit, or undefined.
        const alone = config.alone || ((_, fn) => fn());
        const listeners = [];
        let views = [];
        let running = false;
        let current = null;
        let again = null;
        // What the person said on this page, by unit id, until the sign-out: "now" or "later" to a task asking for
        // their yes, and that they cannot meet a task's need here.
        let answers = Object.create(null);
        let unmeetable = Object.create(null);
        // The units as the last list gave them, by id.
        let listedById = Object.create(null);
        // The turns this page was given and that are not at an end, by unit id: its own to go on with.
        const turns = turnsIn(config.storage);
        // Not before this may the next request of a run go out (pace()).
        let nextAt = 0;
        // What looks again: what calls it off, how often it did in vain, and whether the list was not answered.
        let callOff = null;
        let inVain = 0;
        let unanswered = false;
        // The last sign-in's or unlock's environment, for an answer or a retry on this page.
        let lastEnv = null;

        function handlerFor(key, version) {
            const ident = `${key}@${version}`;
            return Object.prototype.hasOwnProperty.call(byIdent, ident) ? byIdent[ident] : null;
        }

        function listed() {
            const out = [];
            for (const ident of Object.keys(byIdent)) {
                out.push({ key: byIdent[ident].key, version: byIdent[ident].version,
                    routes: byIdent[ident].routes.slice() });
            }
            return out;
        }

        // Why a task that would hold the person does not, or null.
        function droppedWhy(v) {
            if (v.status === 'needs-update') return 'update';
            if (v.attempts >= MAX_FAILURES) return 'failures';
            if (v.status === 'waiting' && (unmeetable[v.id] || !MEETABLE.includes(v.waitingFor)
                || v.lastErrorCode === `needs.${v.waitingFor}`)) return 'needs';
            return null;
        }

        function holds(v, dropped) {
            if (dropped) return false;
            if (v.status === 'asking') return true;
            return v.mode === 'blocking' && HOLDS_WHILE.includes(v.status);
        }

        function state() {
            const tasks = Array.from(views, (v) => {
                const t = Object.assign({}, v, { needs: v.needs.slice(), text: Object.assign({}, v.text) });
                t.dropped = droppedWhy(v);
                t.blocks = holds(v, t.dropped);
                return t;
            });
            return {
                running,
                goesOn: running || !!callOff,       // the units are looked at again without the person doing anything
                tasks,
                blocking: tasks.some((t) => t.blocks),
                needsUpdate: tasks.some((t) => t.status === 'needs-update'),
            };
        }

        function notify() {
            const snapshot = state();
            for (const fn of listeners.slice()) {
                try { fn(snapshot); } catch (_) { /* a view's fault is not the runner's */ }
            }
            try {
                if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function'
                    && typeof CustomEvent === 'function') {
                    window.dispatchEvent(new CustomEvent('dockvault:client-tasks', { detail: snapshot }));
                }
            } catch (_) { /* nothing listens */ }
        }

        function subscribe(fn) {
            listeners.push(fn);
            return () => {
                const i = listeners.indexOf(fn);
                if (i >= 0) listeners.splice(i, 1);
            };
        }

        function viewOf(task) {
            return {
                id: task.id, key: task.key, version: task.version, scope: task.scope, mode: task.mode,
                vaultId: task.vault_id || null, status: task.state, waitingFor: null,
                itemsDone: task.items_done || 0, itemsTotal: task.items_total == null ? null : task.items_total,
                attempts: task.attempts || 0, lastErrorCode: task.last_error_code || null, mismatch: false,
                trigger: task.trigger || null, needs: Array.isArray(task.needs) ? task.needs.slice() : [],
                accessBeforeDone: task.access_before_done || null, text: textOf(task),
            };
        }

        function update(view, changes) {
            Object.assign(view, changes);
            notify();
        }

        // What a step on a vault carries back as the list gave it: the vault's team generation and key epoch (the
        // server refuses a step that carries no epoch, as one on an old one). Nothing for a person's own unit.
        function fenceOf(task) {
            if (task.scope !== 'vault') return {};
            return { generation: task.generation, key_epoch: task.key_epoch };
        }

        async function runTask(env, task, handler, view) {
            const fence = fenceOf(task);
            const leasePath = `/client-tasks/${encodeURIComponent(task.id)}/lease`;
            const progressPath = `/client-tasks/${encodeURIComponent(task.id)}/progress`;
            const leaseBody = Object.assign({ lease: null }, fence);
            let stopped = null;

            // Told to stop, or that the unit is at its end: the turn is no more. Any other stop leaves it.
            function stop(status) {
                stopped = stopped || status;
                if (!GOES_ON.includes(stopped)) turns.set(task.id, null);
                throw new Stopped(stopped);
            }

            // Whether the run may go on: the session it began with, and what the task needs.
            function mayGoOn() {
                if (stopped) stop(stopped);
                if (!env.live()) stop('stopped');
                const need = unmetNeed(task, env);
                if (need) {
                    view.waitingFor = need;
                    stop('waiting');
                }
            }

            // Waits, as long as the run may go on.
            async function rest(ms) {
                const until = now() + ms;
                while (now() < until) {
                    await wait(Math.min(until - now(), SLICE_MS));
                    mayGoOn();
                }
            }

            // One request. Asked too often, or told that the server is busy or away for a moment, the same one goes
            // again after the wait the server names. Fails with "network" where the server gave no answer: not
            // reached, the answer lost, or nothing but AWAY from whatever stands in front of it.
            async function send(method, path, body) {
                for (let busy = 0; ;) {
                    await rest(nextAt - now());
                    let answer = null;
                    try { answer = await env.request(method, path, body); } catch (_) { /* no answer */ }
                    if (!answer) throw codeError('network');
                    pace(answer);
                    const away = AWAY.includes(answer.status);
                    if (answer.status !== 429 && !away) return answer;
                    if (away) busy += 1;
                    if (busy > BUSY_MOST) throw codeError('network');
                    await rest((answer.retryAfter || PAUSE_SECONDS) * 1000);
                }
            }

            const mine = turns.get(task.id);
            let taken = mine ? await send('POST', leasePath, Object.assign({ lease: mine }, fence)) : null;
            if (!taken || taken.status !== 200) taken = await send('POST', leasePath, leaseBody);
            if (!taken || taken.status !== 200 || !taken.data || typeof taken.data.lease !== 'string') {
                if (stopStatus(taken) !== 'stopped') turns.set(task.id, null);
                update(view, { status: stopStatus(taken) });
                return;
            }
            const leaseId = taken.data.lease;
            if (env.live()) turns.set(task.id, leaseId);
            const leaseSeconds = taken.data.lease_seconds || LEASE_SECONDS;
            let takenAt = now();
            update(view, { status: 'running', waitingFor: null });

            // Still this app's turn: the run may go on, and the lease, renewed at half its time.
            async function live() {
                mayGoOn();
                if (now() - takenAt < leaseSeconds * 500) return;
                const body = Object.assign({ lease: leaseId }, fence);
                const renewed = await send('POST', leasePath, body);
                if (!renewed || renewed.status !== 200) stop(stopStatus(renewed));
                takenAt = now();
            }

            async function report(fields) {
                const body = { lease: leaseId };
                for (const [name, value] of Object.entries(fields)) {
                    if (value !== undefined) body[name] = value;
                }
                Object.assign(body, fence);
                const answer = await send('POST', progressPath, body);
                if (!answer || answer.status !== 200 || !answer.data) stop(stopStatus(answer));
                if (['done', 'failed'].includes(fields.state)) turns.set(task.id, null);
                inVain = 0;
                return answer.data;
            }

            async function call(method, path, body) {
                await live();
                // No query string: no declared route has one, and what it carries lands in access logs.
                const allowed = typeof path === 'string' && !/[?#]/.test(path) && handler.patterns.some(
                    (p) => p.method === method && p.path.test(path));
                if (!allowed) throw codeError('route.undeclared');
                if (body !== undefined && bodyProblem(body, 0)) throw codeError('body.refused');
                return send(method, path, body);
            }

            async function progress(fields) {
                await live();
                const f = fields || {};
                if (f.cursor != null && bodyProblem(f.cursor, 1)) throw codeError('cursor.refused');
                const answer = await report({ state: 'running', cursor: f.cursor, items_done: f.itemsDone,
                    items_total: f.itemsTotal });
                const t = answer.task || {};
                update(view, { itemsDone: t.items_done == null ? view.itemsDone : t.items_done,
                    itemsTotal: t.items_total == null ? view.itemsTotal : t.items_total });
            }

            // One item: the write, its read-back, and only then the old form given up and the progress reported.
            async function item(spec) {
                await live();
                await spec.write();
                await live();
                let holds = false;
                try {
                    holds = (await spec.readBack()) === true;
                } catch (error) {
                    // Without an answer nothing is known of what is there.
                    if (error instanceof Stopped || (error && error.code === 'network')) throw error;
                }
                if (!holds) throw codeError('readback.failed');
                if (typeof spec.giveUpOld === 'function') {
                    await live();
                    await spec.giveUpOld();
                }
                await progress({ cursor: spec.cursor, itemsDone: spec.itemsDone, itemsTotal: spec.itemsTotal });
            }

            const ctx = Object.freeze({
                task: Object.freeze({ id: task.id, key: task.key, version: task.version, scope: task.scope,
                    vaultId: task.vault_id || null, generation: task.generation == null ? null : task.generation,
                    keyEpoch: task.key_epoch == null ? null : task.key_epoch,
                    itemsDone: task.items_done || 0, itemsTotal: task.items_total == null ? null : task.items_total }),
                cursor: task.cursor == null ? null : task.cursor,
                call, item, progress,
                fail(code) { throw codeError(code); },
                async leave() {
                    await live();
                    await report({ state: 'waiting' });
                    stop('left');
                },
            });

            try {
                await handler.run(ctx);
                if (stopped) throw new Stopped(stopped);
                await live();
                const answer = await report({ state: 'done' });
                const t = answer.task || {};
                const changes = { status: t.state || (answer.mismatch ? 'failed' : 'done'), mismatch: !!answer.mismatch,
                    itemsDone: t.items_done == null ? view.itemsDone : t.items_done };
                if (answer.mismatch) {
                    // Set aside: a failure on the server, with its count and the mode now in force.
                    Object.assign(changes, { attempts: t.attempts == null ? view.attempts + 1 : t.attempts,
                        lastErrorCode: t.last_error_code || null, mode: t.mode || view.mode });
                }
                update(view, changes);
            } catch (err) {
                if (err instanceof Stopped || stopped) {
                    update(view, { status: stopped || err.status });
                    return;
                }
                const code = err && typeof err.code === 'string' && ERROR_CODE.test(err.code) ? err.code
                    : 'handler.failed';
                let answer = null;
                try {
                    // Reported on a lease still this app's, renewed first as a success's is: a step that took longer
                    // than the lease would otherwise go unreported, and never count.
                    await live();
                    answer = await report({ state: 'failed', error_code: code });
                } catch (refused) {
                    update(view, { status: refused instanceof Stopped ? refused.status : 'stopped' });
                    return;
                }
                const t = (answer && answer.task) || {};
                update(view, { status: 'failed', lastErrorCode: code, attempts: t.attempts || view.attempts + 1,
                    mode: t.mode || view.mode });
            }
        }

        async function runOnce(env) {
            let answer;
            unanswered = true;
            try {
                answer = await env.request('GET', '/client-tasks/mine');
            } catch (_) {
                return;
            }
            unanswered = !!answer && (answer.status === 429 || answer.status >= 500);
            if (!answer || answer.status !== 200 || !answer.data || !Array.isArray(answer.data.tasks)) return;
            const tasks = answer.data.tasks.filter((t) => t && typeof t.id === 'string');
            if (!tasks.length && !views.length) return;
            views = Array.from(tasks, viewOf);
            // One put off until the next sign-in says so from the start: drawn as about to run for a moment, it would
            // lose its "Do it now", and the keyboard with it.
            for (const v of views) if (v.status === 'pending' && answers[v.id] === 'later') v.status = 'later';
            listedById = Object.create(null);
            for (const task of tasks) listedById[task.id] = task;
            notify();
            for (let i = 0; i < tasks.length; i++) {
                const task = tasks[i];
                const view = views[i];
                if (!env.live()) return;
                if (FINISHED.includes(task.state)) continue;
                const handler = handlerFor(task.key, task.version);
                if (!handler) {
                    update(view, { status: 'needs-update' });
                    continue;
                }
                if (task.trigger === 'consent' && !task.consented_at && answers[task.id] !== 'now') {
                    update(view, { status: answers[task.id] === 'later' ? 'later' : 'asking' });
                    continue;
                }
                const need = unmetNeed(task, env);
                if (need) {
                    update(view, { status: 'waiting', waitingFor: need });
                    continue;
                }
                try {
                    const ran = await alone(task.id, async () => {
                        await runTask(env, task, handler, view);
                        return true;
                    });
                    if (!ran) update(view, { status: 'elsewhere' });
                } catch (error) {
                    update(view, { status: error instanceof Stopped ? error.status : 'stopped' });
                }
            }
        }

        function environment(options) {
            const o = options || {};
            return {
                request: o.request,
                unlocked: typeof o.unlocked === 'function' ? o.unlocked : () => !!o.unlocked,
                live: typeof o.live === 'function' ? o.live : () => true,
                capabilities: Array.isArray(o.capabilities) ? o.capabilities : [],
                clientVersion: o.clientVersion || null,
            };
        }

        // When the units are to be looked at again without the person doing anything, in milliseconds; 0: not at all.
        function againIn(env) {
            if (!env.live()) return 0;
            const turn = (LEASE_SECONDS + 5) * 1000;
            if (views.some((v) => v.status === 'elsewhere')) return turn;
            const cut = views.some((v) => v.status === 'stopped'
                || (v.status === 'failed' && v.lastErrorCode === 'network' && v.attempts < MAX_FAILURES));
            return cut || unanswered ? turn * 2 ** Math.min(inVain, 3) : 0;
        }

        function forgetLook() {
            if (callOff) callOff();
            callOff = null;
        }

        // How many requests the account may still make now, where the server says so: below what is left to the person,
        // the next of a run waits for its own share to come back.
        function pace(answer) {
            if (answer.limit > 0 && answer.remaining < answer.limit * (1 - SHARE)) {
                nextAt = now() + 60000 / (answer.limit * SHARE);
            }
        }

        // Ask the server for this person's units and run them, at a sign-in or an unlock. Never rejects. Called
        // while a run is under way, it runs once more when that run ends (an unlock may meet a need).
        function at(moment, options) {
            const env = environment(options);
            if (typeof env.request !== 'function') return Promise.resolve();
            lastEnv = env;
            forgetLook();
            if (moment !== 'again') inVain = 0;
            if (current) {
                again = env;
                return current;
            }
            running = true;
            current = (async () => {
                let next = env;
                while (next) {
                    again = null;
                    try { await runOnce(next); } catch (_) { /* nothing of the sign-in waits for this */ }
                    const ms = again || !later ? 0 : againIn(next);
                    if (ms) {
                        const same = next;
                        inVain += 1;
                        callOff = later(() => { callOff = null; if (same.live()) at('again', same); }, ms);
                    }
                    next = again;
                }
            })().finally(() => {
                current = null;
                running = false;
                if (views.length) notify();
            });
            return current;
        }

        // Run the list again with the last sign-in's environment: a retry, or a task the person said yes to.
        function rerun(moment) {
            if (!lastEnv || !lastEnv.live()) return Promise.resolve();
            return at(moment, lastEnv);
        }

        function find(id) {
            return views.find((v) => v.id === id) || null;
        }

        // The person's answer to a task asking for their yes: "now" runs it, "later" leaves it until the next
        // sign-in.
        function answer(id, choice) {
            const view = find(id);
            if (!view || (choice !== 'now' && choice !== 'later')) return Promise.resolve();
            answers[id] = choice;
            if (choice === 'later') {
                if (view.status === 'asking') update(view, { status: 'later' });
                return Promise.resolve();
            }
            return rerun('answer');
        }

        // Tell the server the person cannot meet the unlock the task waits for: on the unit's lease, a "waiting"
        // with the need's code. A refusal (another app holds the turn) is let go.
        async function tellCannotMeet(env, view) {
            const task = listedById[view.id];
            if (!task) return;
            const fence = fenceOf(task);
            const base = `/client-tasks/${encodeURIComponent(view.id)}`;
            const leaseBody = Object.assign({ lease: turns.get(view.id) }, fence);
            const taken = await env.request('POST', `${base}/lease`, leaseBody);
            if (!taken || taken.status !== 200 || !taken.data || typeof taken.data.lease !== 'string') return;
            turns.set(view.id, null);
            const body = Object.assign({ lease: taken.data.lease, state: 'waiting',
                error_code: `needs.${view.waitingFor}` }, fence);
            const answer = await env.request('POST', `${base}/progress`, body);
            const t = answer && answer.status === 200 && answer.data && answer.data.task;
            if (t && views.includes(view)) {
                update(view, { mode: t.mode || view.mode, lastErrorCode: t.last_error_code || view.lastErrorCode });
            }
        }

        // The person cannot meet what the task waits for here (they cannot unlock): it never holds them on this
        // page, and the server is told, so the next sign-in does not hold them either.
        function cannotMeet(id) {
            const view = find(id);
            if (!view || unmeetable[id]) return Promise.resolve();
            unmeetable[id] = true;
            notify();
            const env = lastEnv;
            if (!env || !env.live() || view.status !== 'waiting' || view.waitingFor !== 'unlocked-key') {
                return Promise.resolve();
            }
            return tellCannotMeet(env, view).catch(() => {});
        }

        function retry() {
            return rerun('retry');
        }

        // Forget what this page knows, at a sign-out.
        function clear() {
            const had = views.length > 0;
            views = [];
            answers = Object.create(null);
            unmeetable = Object.create(null);
            turns.clear();
            forgetLook();
            inVain = 0;
            listedById = Object.create(null);
            lastEnv = null;
            if (had) notify();
        }

        return Object.freeze({ handlerFor, listed, at, state, subscribe, clear, answer, cannotMeet, retry });
    }

    // What names the session on a request. The web app's page holds a marker of its session ("session.<...>.<id>": the
    // token itself is in a cookie the page cannot read) and sends the marker's id with the page's own header; anything
    // else is a token, sent as one.
    function sessionHeaders(current) {
        if (typeof current === 'string' && current.startsWith('session.')) {
            return { 'X-DV-Client': 'page', 'X-DV-Session': current.slice(current.lastIndexOf('.') + 1) };
        }
        return { Authorization: `Bearer ${current}` };
    }

    // The page's own requests: the session's (a function gives the one in force at each request, so a renewal does
    // not stop a run), the server's answer read as JSON when it is, nothing logged.
    function browserRequest(base, token) {
        return async (method, path, body) => {
            const current = typeof token === 'function' ? token() : token;
            if (!current) return { status: 401, data: null };
            const init = { method, headers: sessionHeaders(current), credentials: 'same-origin' };
            if (body !== undefined) {
                init.headers['Content-Type'] = 'application/json';
                init.body = JSON.stringify(body);
            }
            const response = await fetch(`${base}${path}`, init);
            let data = null;
            try { data = await response.json(); } catch (_) { data = null; }
            const said = (name) => {
                const n = parseInt(response.headers && response.headers.get(name), 10);
                return n >= 0 ? n : null;
            };
            return { status: response.status, data, retryAfter: said('Retry-After'), limit: said('X-RateLimit-Limit'),
                remaining: said('X-RateLimit-Remaining') };
        };
    }

    const runner = createRunner({
        handlers: HANDLERS,
        storage: () => sessionStorage,
        later: (fn, ms) => {
            const timer = setTimeout(fn, ms);
            if (timer && timer.unref) timer.unref();        // Node's: no process waits for it
            return () => clearTimeout(timer);
        },
        alone: (id, fn) => (typeof navigator !== 'undefined' && navigator.locks
            ? navigator.locks.request(`dv-client-task-${id}`, { ifAvailable: true },
                (lock) => (lock ? fn() : undefined))
            : fn()),
    });

    // At a sign-in or an unlock: options {base, token, live, unlocked}; {request, ...} in the tests.
    function at(moment, options) {
        const o = Object.assign({}, options || {});
        if (typeof o.request !== 'function') {
            if (!o.token || typeof fetch !== 'function') return Promise.resolve();
            o.request = browserRequest(o.base || '', o.token);
        }
        return runner.at(moment, o);
    }

    return Object.freeze({
        handlerFor: runner.handlerFor, listed: runner.listed, at, state: runner.state,
        subscribe: runner.subscribe, clear: runner.clear, answer: runner.answer, cannotMeet: runner.cannotMeet,
        retry: runner.retry, createRunner,
    });
})();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = ClientTasks;
}
