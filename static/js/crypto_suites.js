/**
 * The registry of cryptographic suites, as the browser reads it.
 *
 * The same file as app/core/crypto_suites.py reads, docs/crypto-suites.json, under the same rules
 * (docs/design/vault-crypto-suite-registry.md). A test compares this reader's view with the Python
 * reader's and with the file, and fails on any difference.
 *
 * The registry is not fetched. A copy of the file travels inside this script, between two marker
 * lines, so the registry a page holds is the one that came with its code: a server answer cannot
 * change what the page accepts. The copy is byte for byte the file; a test checks that too.
 *
 * Loading this script checks the copy. A copy that breaks a rule throws, so `CryptoSuites` is never
 * defined with a registry it had to repair, and whatever needs it fails where it is first used.
 *
 * Messages are the Python reader's, word for word, so one list of broken files tests both.
 */
'use strict';

const CryptoSuites = (() => {
    const SCHEMA_VERSION = 1;
    const STATUSES = Object.freeze([
        'preferred', 'allowed', 'legacy-read-only', 'deprecated', 'disabled', 'experimental', 'reserved',
    ]);
    const TOP_FIELDS = ['schema_version', 'about', 'kinds', 'suites', 'wrap_order'];
    const KIND_FIELDS = ['name', 'single_writer', 'summary'];
    const SUITE_REQUIRED = ['id', 'name', 'kind', 'status', 'summary', 'components'];
    // How a wrap suite seals to its recipient's key (the Python reader says more).
    const BODIES = Object.freeze(['hpke', 'kem-dem']);
    // A body of hpke is a hybrid wrap: its kinds, their purpose bytes, the wrap ceiling and the info_label rule
    // (docs/design/vault-zk-hybrid-wrap-v3.md, sections 5.1 and 12). A note's kinds have version 4 of it
    // (docs/design/vault-note-encryption-v1.md, section 4), every other kind version 3.
    const HPKE_PURPOSES = Object.freeze({
        'wrap-direct': 1, 'wrap-team': 2, 'wrap-teampriv': 3, 'wrap-index': 5, 'wrap-linktoken': 6,
        'wrap-note': 8, 'wrap-notelink': 9,
    });
    const HPKE_VERSIONS = Object.freeze({ 'wrap-note': 4, 'wrap-notelink': 4 });
    const HPKE_MAX_WRAP = 8192;
    // Two kinds seal one short random value with hpke, so a suite of theirs has only its info_label and that
    // value's length: a proof of possession (section 5.4: the challenge the server seals), and half of the
    // secret two browsers in a call share (docs/design/calls.md). Each with what a message calls it.
    const HPKE_SHORT = Object.freeze({
        proof: Object.freeze(['challenge_length', 'a proof']),
        'call-half': Object.freeze(['half_length', "half of a call's secret"]),
    });
    const HPKE_SHORT_LENGTHS = Object.freeze([16, 64]);
    const HPKE_MAX_INFO_LABEL = 15;
    const INFO_LABEL = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
    const SUITE_OPTIONAL = ['label', 'label_field', 'key_suite', 'body', 'params', 'source'];
    const COMPONENT_REQUIRED = ['role', 'alg'];
    const COMPONENT_FIELDS = ['role', 'alg', 'spec'];
    const LEVEL_FIELDS = ['name', 'post_quantum', 'summary', 'suites'];
    const MAX_NAME_LENGTH = 64;
    const MAX_LABEL_LENGTH = 50;

    const ID = /^0x[0-9a-f]{4}$/;
    const NAME = /^dv-[a-z0-9]+(?:-[a-z0-9]+)*$/;
    const KIND = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
    const ROLE = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
    const PARAM = /^[a-z][a-z0-9_]*$/;
    const SOURCE = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/;
    const PRINTABLE_ASCII = /^[\x20-\x7e]*$/;

    class RegistryError extends Error {
        constructor(message) {
            super(message);
            this.name = 'RegistryError';
            this.isRegistryError = true;
        }
    }

    const fail = message => { throw new RegistryError(message); };

    // A value quoted in a message, as JSON writes it: the Python reader quotes the same way.
    const q = value => JSON.stringify(value);

    const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
    const isWholeNumber = value => typeof value === 'number' && Number.isInteger(value);
    const has = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

    function text(value, where) {
        if (typeof value !== 'string' || value.trim() === '') fail(`${where} must be a non-empty string`);
        return value;
    }

    function fields(obj, where, allowed, required) {
        if (!isObject(obj)) fail(`${where} must be an object`);
        const unknown = Object.keys(obj).filter(k => !allowed.includes(k)).sort();
        if (unknown.length) fail(`${where} has unknown fields: ${unknown.join(', ')}`);
        const missing = required.filter(f => !has(obj, f));
        if (missing.length) fail(`${where} lacks: ${missing.join(', ')}`);
    }

    function parseKind(obj, index) {
        const where = `kinds[${index}]`;
        fields(obj, where, KIND_FIELDS, KIND_FIELDS);
        const name = text(obj.name, `${where}.name`);
        if (!KIND.test(name)) fail(`${where}.name ${q(name)} is not a lowercase, hyphenated word`);
        if (typeof obj.single_writer !== 'boolean') fail(`${where}.single_writer must be true or false`);
        return Object.freeze({
            name, single_writer: obj.single_writer, summary: text(obj.summary, `${where}.summary`),
        });
    }

    function parseComponent(obj, where) {
        fields(obj, where, COMPONENT_FIELDS, COMPONENT_REQUIRED);
        const role = text(obj.role, `${where}.role`);
        if (!ROLE.test(role)) fail(`${where}.role ${q(role)} is not a lowercase, hyphenated word`);
        let spec = has(obj, 'spec') ? obj.spec : null;
        if (spec !== null) spec = text(spec, `${where}.spec`);
        return Object.freeze({ role, alg: text(obj.alg, `${where}.alg`), spec });
    }

    function parseSuite(obj, index, kinds) {
        let where = `suites[${index}]`;
        fields(obj, where, SUITE_REQUIRED.concat(SUITE_OPTIONAL), SUITE_REQUIRED);
        const name = text(obj.name, `${where}.name`);
        where = `suite ${q(name)}`;
        if (!NAME.test(name) || name.length > MAX_NAME_LENGTH) {
            fail(`${where}: a name is 'dv-' and lowercase hyphenated words, at most ${MAX_NAME_LENGTH} characters`);
        }
        const id = text(obj.id, `${where}.id`);
        if (!ID.test(id) || id === '0x0000' || id === '0xffff') {
            fail(`${where}: an id is '0x' and four lowercase hex digits, not 0x0000 or 0xffff`);
        }
        const kind = text(obj.kind, `${where}.kind`);
        if (!has(kinds, kind)) fail(`${where}: the kind ${q(kind)} is not declared`);
        const status = text(obj.status, `${where}.status`);
        if (!STATUSES.includes(status)) fail(`${where}: the status ${q(status)} is not one of ${STATUSES.join(', ')}`);

        const components = obj.components;
        if (!Array.isArray(components) || components.length === 0) fail(`${where}.components must be a non-empty list`);
        const parsedComponents = Object.freeze(
            components.map((c, i) => parseComponent(c, `${where}.components[${i}]`)));

        let label = has(obj, 'label') ? obj.label : null;
        let labelField = has(obj, 'label_field') ? obj.label_field : null;
        if (label !== null) {
            label = text(label, `${where}.label`);
            if (label !== label.trim() || label.length > MAX_LABEL_LENGTH || !/^[\x00-\x7f]*$/.test(label)) {
                fail(`${where}: a label is printable ASCII with no surrounding space, at most ${MAX_LABEL_LENGTH} characters`);
            }
            if (!PRINTABLE_ASCII.test(label)) fail(`${where}: a label is printable ASCII`);
            labelField = text(labelField, `${where}.label_field`);
        } else if (labelField !== null) {
            fail(`${where}: a label_field without a label`);
        }

        let keySuite = has(obj, 'key_suite') ? obj.key_suite : null;
        if (keySuite !== null) keySuite = text(keySuite, `${where}.key_suite`);

        let body = has(obj, 'body') ? obj.body : null;
        if (body !== null) {
            body = text(body, `${where}.body`);
            if (!BODIES.includes(body)) fail(`${where}: the body ${q(body)} is not one of ${BODIES.join(', ')}`);
            if (keySuite === null) {
                fail(`${where}: a body without a key_suite (a body seals to a recipient's key)`);
            }
        }

        const params = has(obj, 'params') ? obj.params : {};
        if (!isObject(params)) fail(`${where}.params must be an object`);
        for (const [key, value] of Object.entries(params)) {
            if (!PARAM.test(key)) fail(`${where}.params: ${q(key)} is not a lowercase word`);
            if (!(isWholeNumber(value) && value >= 0) && !(typeof value === 'string' && value !== '')) {
                fail(`${where}.params.${key} must be a non-empty string or a whole number`);
            }
        }

        const source = has(obj, 'source') ? obj.source : [];
        if (!Array.isArray(source)) fail(`${where}.source must be a list`);
        for (const path of source) {
            if (typeof path !== 'string' || !SOURCE.test(path)
                    || path.split('/').some(part => part === '.' || part === '..')) {
                fail(`${where}.source: ${q(path)} is not a path inside the repository`);
            }
        }
        if (new Set(source).size !== source.length) fail(`${where}.source names a file twice`);

        const paramCount = Object.keys(params).length;
        if (status === 'reserved') {
            // A reserved suite holds a name and an id; it says nothing an implementation could act on.
            if (label !== null) fail(`${where}: a reserved suite has no label (nothing writes it)`);
            if (paramCount) fail(`${where}: a reserved suite has no params (its design fixes them)`);
            if (body !== null) fail(`${where}: a reserved suite has no body (its design chooses it)`);
            if (source.length) fail(`${where}: a reserved suite has no source (nothing implements it)`);
        } else if (!source.length) {
            fail(`${where}: a suite in use names the source that implements it`);
        }
        if (status !== 'reserved' && kind.startsWith('wrap-') && keySuite !== null && body === null) {
            fail(`${where}: a wrap in use that seals to a key_suite names its body`);
        }
        if (body === 'hpke') checkHpke(where, kind, label, params);

        return Object.freeze({
            id, name, kind, status,
            summary: text(obj.summary, `${where}.summary`),
            components: parsedComponents,
            label, label_field: labelField, key_suite: keySuite, body,
            params: Object.freeze(Object.assign({}, params)),
            source: Object.freeze(source.slice()),
            number: parseInt(id.slice(2), 16),
            usable: status !== 'reserved',
        });
    }

    // What a suite whose body is hpke must say before it is read (the hybrid wrap design, section 12).
    function checkHpke(where, kind, label, params) {
        if (!has(HPKE_PURPOSES, kind) && !has(HPKE_SHORT, kind)) {
            fail(`${where}: a body of hpke is for a wrap kind with a hybrid form, a proof or half of a call's secret`);
        }
        if (label !== null) fail(`${where}: a body of hpke has no label (a row names its suite by id)`);
        if (has(HPKE_SHORT, kind)) {
            checkHpkeShort(where, kind, params);
            return;
        }
        const version = has(HPKE_VERSIONS, kind) ? HPKE_VERSIONS[kind] : 3;
        if (params.version !== version) fail(`${where}: a body of hpke has params.version ${version}`);
        if (params.purpose !== HPKE_PURPOSES[kind]) fail(`${where}: params.purpose is not the purpose of ${kind}`);
        checkInfoLabel(where, params.info_label);
        const sizes = ['length', 'min_length', 'max_length'].filter(key => has(params, key)).sort();
        const shapeOk = (sizes.length === 1 && sizes[0] === 'length')
            || (sizes.length === 2 && sizes[0] === 'max_length' && sizes[1] === 'min_length');
        const inRange = key => isWholeNumber(params[key]) && params[key] >= 1 && params[key] <= HPKE_MAX_WRAP;
        if (!shapeOk || !sizes.every(inRange) || (sizes.length === 2 && params.min_length > params.max_length)) {
            fail(`${where}: a body of hpke gives length, or min_length and max_length, from 1 to ${HPKE_MAX_WRAP}`);
        }
    }

    // A short random value sealed with hpke gives its info_label and the value's length, nothing else.
    function checkHpkeShort(where, kind, params) {
        const [param, what] = HPKE_SHORT[kind];
        const keys = Object.keys(params).sort();
        if (keys.length !== 2 || keys[0] !== param || keys[1] !== 'info_label') {
            fail(`${where}: ${what} whose body is hpke has params ${param} and info_label only`);
        }
        checkInfoLabel(where, params.info_label);
        const [low, high] = HPKE_SHORT_LENGTHS;
        const length = params[param];
        if (!isWholeNumber(length) || length < low || length > high) {
            fail(`${where}: params.${param} is a whole number from ${low} to ${high}`);
        }
    }

    function checkInfoLabel(where, infoLabel) {
        if (typeof infoLabel !== 'string' || !INFO_LABEL.test(infoLabel) || infoLabel.length > HPKE_MAX_INFO_LABEL) {
            fail(`${where}: params.info_label is lowercase ASCII letters, digits and hyphens, 1 to `
                + `${HPKE_MAX_INFO_LABEL} bytes`);
        }
    }

    // No two hpke suites share an info_label, none is a prefix of another, and none is a registry name or
    // label, so that no two constructions can make the same HPKE info.
    function checkInfoLabels(suites) {
        const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
        const held = suites.filter(s => s.body === 'hpke').map(s => [s.params.info_label, s.name])
            .sort((a, b) => cmp(a[0], b[0]) || cmp(a[1], b[1]));
        const taken = new Set(suites.map(s => s.name));
        for (const s of suites) if (s.label !== null) taken.add(s.label);
        for (let i = 0; i + 1 < held.length; i++) {
            const [a, aName] = held[i];
            const [b, bName] = held[i + 1];
            if (a === b) fail(`the info_label ${q(a)} names both ${q(aName)} and ${q(bName)}`);
            if (b.startsWith(a)) fail(`the info_label ${q(a)} is a prefix of ${q(b)}`);
        }
        for (const [infoLabel, name] of held) {
            if (taken.has(infoLabel)) {
                fail(`suite ${q(name)}: the info_label ${q(infoLabel)} is a registry name or label`);
            }
        }
    }

    // No name is a prefix or a suffix of another, so a search for one never finds another.
    function checkNames(names) {
        const ordered = names.slice().sort();
        for (let i = 0; i + 1 < ordered.length; i++) {
            if (ordered[i + 1].startsWith(ordered[i])) {
                fail(`the name ${q(ordered[i])} is a prefix of ${q(ordered[i + 1])}`);
            }
        }
        const reverse = s => s.split('').reverse().join('');
        const reversed = names.map(reverse).sort();
        for (let i = 0; i + 1 < reversed.length; i++) {
            if (reversed[i + 1].startsWith(reversed[i])) {
                fail(`the name ${q(reverse(reversed[i]))} is a suffix of ${q(reverse(reversed[i + 1]))}`);
            }
        }
    }

    function canonicalComponent(c) {
        // A component's spec is optional in the file; the view leaves it out where the file does.
        const out = { role: c.role, alg: c.alg };
        if (c.spec !== null) out.spec = c.spec;
        return out;
    }

    function canonicalSuite(s) {
        return {
            id: s.id, name: s.name, kind: s.kind, status: s.status, summary: s.summary,
            label: s.label, label_field: s.label_field, key_suite: s.key_suite, body: s.body,
            components: s.components.map(canonicalComponent),
            params: Object.assign({}, s.params),
            source: s.source.slice(),
        };
    }

    // The ordered list of wrap levels, lowest first (the Python reader says more). Each names wraps to a
    // key, and each wrap is in one level at most.
    function parseWrapOrder(data, suites) {
        if (!Array.isArray(data)) fail('wrap_order must be a list');
        const byName = new Map(suites.map(s => [s.name, s]));
        const seenLevels = new Set();
        const placed = new Map();
        return Object.freeze(data.map((obj, index) => {
            let where = `wrap_order[${index}]`;
            fields(obj, where, LEVEL_FIELDS, LEVEL_FIELDS);
            const name = text(obj.name, `${where}.name`);
            if (!KIND.test(name)) fail(`${where}.name ${q(name)} is not a lowercase, hyphenated word`);
            where = `wrap level ${q(name)}`;
            if (seenLevels.has(name)) fail(`${where} is listed twice`);
            seenLevels.add(name);
            if (typeof obj.post_quantum !== 'boolean') fail(`${where}: post_quantum must be true or false`);
            const summary = text(obj.summary, `${where}.summary`);
            const names = obj.suites;
            if (!Array.isArray(names) || names.length === 0) fail(`${where}.suites must be a non-empty list`);
            for (const suiteName of names) {
                const suite = typeof suiteName === 'string' && byName.has(suiteName) ? byName.get(suiteName) : null;
                if (suite === null) fail(`${where}: ${q(suiteName)} is not a suite`);
                if (!suite.kind.startsWith('wrap-') || suite.key_suite === null) {
                    fail(`${where}: ${q(suiteName)} does not wrap to a key`);
                }
                if (placed.has(suiteName)) {
                    fail(`${where}: ${q(suiteName)} is ranked in ${q(placed.get(suiteName))} too`);
                }
                placed.set(suiteName, name);
            }
            return Object.freeze({
                name, post_quantum: obj.post_quantum, summary, suites: Object.freeze(names.slice()),
            });
        }));
    }

    function buildView(schemaVersion, kinds, suites, wrapOrder) {
        const kindsByName = new Map(kinds.map(k => [k.name, k]));
        const byId = new Map(suites.map(s => [s.id, s]));
        const byName = new Map(suites.map(s => [s.name, s]));
        const byLabel = new Map(suites.filter(s => s.label !== null).map(s => [s.label, s]));
        const levels = new Map(wrapOrder.map(w => [w.name, w]));
        const levelOf = new Map(wrapOrder.flatMap(w => w.suites.map(name => [name, w])));
        const lookup = (map, key) => {
            if (!map.has(key)) throw new RangeError(String(key));
            return map.get(key);
        };
        const ofKind = kind => {
            if (!kindsByName.has(kind)) throw new RangeError(String(kind));
            return Object.freeze(suites.filter(s => s.kind === kind));
        };
        const preferred = kind => Object.freeze(ofKind(kind).filter(s => s.status === 'preferred'));
        // Every label of a kind a reader must recognise, sorted. A reserved suite has none.
        const labels = kind => Object.freeze(ofKind(kind).filter(s => s.label !== null).map(s => s.label).sort());
        const view = {
            schemaVersion,
            kinds,
            suites,
            kind: name => lookup(kindsByName, name),
            byId: id => lookup(byId, id),
            byName: name => lookup(byName, name),
            // The suite a stored label names, or null for a label this registry does not know.
            byLabel: label => (typeof label === 'string' && byLabel.has(label) ? byLabel.get(label) : null),
            ofKind,
            preferred,
            labels,
            wrapOrder,
            wrapLevel: name => lookup(levels, name),
            // The place of a level in the ordered list, from 0, the lowest.
            wrapPosition: name => wrapOrder.indexOf(lookup(levels, name)),
            // The level a wrap suite ranks in, or null for a suite the list does not rank.
            wrapLevelOf: name => (levelOf.has(name) ? levelOf.get(name) : null),
            canonical: () => ({
                schema_version: schemaVersion,
                kinds: kinds.map(k => ({ name: k.name, single_writer: k.single_writer, summary: k.summary })),
                suites: suites.map(canonicalSuite),
                wrap_order: wrapOrder.map(w => ({
                    name: w.name, post_quantum: w.post_quantum, summary: w.summary, suites: w.suites.slice(),
                })),
                derived: Object.fromEntries(kinds.map(k => [k.name, {
                    preferred: preferred(k.name).map(s => s.name),
                    labels: labels(k.name).slice(),
                    usable: ofKind(k.name).filter(s => s.usable).map(s => s.name),
                }])),
            }),
        };
        return Object.freeze(view);
    }

    /** Check an already-decoded registry and build its view. Throws RegistryError on any broken rule. */
    function parse(data) {
        fields(data, 'the registry', TOP_FIELDS, TOP_FIELDS);
        const version = data.schema_version;
        if (!isWholeNumber(version) || version !== SCHEMA_VERSION) {
            fail(`schema_version ${q(version)} is not ${SCHEMA_VERSION}, the version this reader knows`);
        }
        text(data.about, 'about');

        if (!Array.isArray(data.kinds) || data.kinds.length === 0) fail('kinds must be a non-empty list');
        const kinds = Object.freeze(data.kinds.map((k, i) => parseKind(k, i)));
        const kindNames = kinds.map(k => k.name);
        if (new Set(kindNames).size !== kindNames.length) fail('a kind is declared twice');
        const declared = Object.fromEntries(kinds.map(k => [k.name, k]));

        if (!Array.isArray(data.suites) || data.suites.length === 0) fail('suites must be a non-empty list');
        const suites = Object.freeze(data.suites.map((s, i) => parseSuite(s, i, declared)));

        const seenIds = new Map();
        const seenNames = new Map();
        const seenLabels = new Map();
        for (const s of suites) {
            if (seenIds.has(s.id)) fail(`the id ${s.id} is used by ${q(seenIds.get(s.id))} and ${q(s.name)}`);
            seenIds.set(s.id, s.name);
            if (seenNames.has(s.name)) fail(`the name ${q(s.name)} is used twice`);
            seenNames.set(s.name, s);
            if (s.label !== null) {
                if (seenLabels.has(s.label)) {
                    fail(`the label ${q(s.label)} names both ${q(seenLabels.get(s.label))} and ${q(s.name)}`);
                }
                seenLabels.set(s.label, s.name);
            }
        }
        checkNames(Array.from(seenNames.keys()));
        checkInfoLabels(suites);

        for (let i = 0; i + 1 < suites.length; i++) {
            if (suites[i].number > suites[i + 1].number) fail('suites must be listed in the order of their ids');
        }

        for (const s of suites) {
            if (s.key_suite === null) continue;
            const target = seenNames.get(s.key_suite);
            if (target === undefined || target.kind !== 'key') {
                fail(`suite ${q(s.name)}: key_suite ${q(s.key_suite)} is not a suite of kind 'key'`);
            }
            if (s.usable && !target.usable) {
                fail(`suite ${q(s.name)} is in use but its key type ${q(target.name)} is reserved`);
            }
        }

        for (const k of kinds) {
            if (!k.single_writer) continue;
            const writers = suites.filter(s => s.kind === k.name && s.status === 'preferred').map(s => s.name);
            if (writers.length > 1) {
                fail(`the kind ${q(k.name)} has one writer, and ${writers.join(', ')} are all preferred`);
            }
        }

        const wrapOrder = parseWrapOrder(data.wrap_order, suites);

        return buildView(version, kinds, suites, wrapOrder);
    }

    // The registry this script was built with: docs/crypto-suites.json, copied byte for byte between
    // the two marker lines below. A test compares the copy with the file.
    const EMBEDDED = (
// @@ begin docs/crypto-suites.json
{
  "schema_version": 1,
  "about": "The cryptographic suites this vault uses, and the ones it reserves. Each suite has an id and a name that are never reused and never change meaning; the label is the text the vault writes into a suite's data to name it, if it writes one. A status says what a build may do with a suite: 'preferred' is what it writes by default, 'allowed' may be read and written where a setting or a source switch selects it, 'legacy-read-only' is read and never written, 'deprecated' and 'disabled' narrow writing (never reading), 'experimental' is behind an opt-in, and 'reserved' holds an id and a name for a suite that no reader and no writer implements. Params are the labels and numbers a construction uses, each exactly as the source writes it. The rules are in docs/design/vault-crypto-suite-registry.md; app/core/crypto_suites.py and static/js/crypto_suites.js read this file and refuse it if it breaks one. The copy shipped with the code is the authority: nothing fetches this file at run time to decide what to accept.",
  "kinds": [
    {"name": "key", "single_writer": false, "summary": "A long-term key type that a member, a team or a vault epoch holds."},
    {"name": "wrap-direct", "single_writer": true, "summary": "A vault's data key wrapped to one member."},
    {"name": "wrap-team", "single_writer": true, "summary": "A hierarchical vault's data key wrapped to the team public key."},
    {"name": "wrap-teampriv", "single_writer": true, "summary": "A team private key wrapped to one member."},
    {"name": "wrap-index", "single_writer": true, "summary": "A vault's name-index key wrapped to one member."},
    {"name": "wrap-linktoken", "single_writer": true, "summary": "A link's address token wrapped to the link's owner."},
    {"name": "wrap-proofkey", "single_writer": true, "summary": "A direct vault epoch's proof key sealed under that epoch's data key."},
    {"name": "wrap-note", "single_writer": true, "summary": "A note's key wrapped to the note's owner."},
    {"name": "wrap-notelink", "single_writer": true, "summary": "The key of a public link to a note wrapped to the link's owner."},
    {"name": "wrap-notecopy", "single_writer": true, "summary": "The key of a copy of a note wrapped to the person it was sent to."},
    {"name": "wrap-event", "single_writer": true, "summary": "An event's key wrapped to one of its people."},
    {"name": "wrap-answer", "single_writer": true, "summary": "The key of an answer to an invitation wrapped to the event's organiser, and to the person who answers."},
    {"name": "wrap-book", "single_writer": true, "summary": "The key of a person's own calendar wrapped to that person."},
    {"name": "wrap-roster", "single_writer": true, "summary": "The key of the list of who is in an event wrapped to its organiser."},
    {"name": "content-zk", "single_writer": true, "summary": "File content of a zero-knowledge vault, encrypted in the browser."},
    {"name": "content-server", "single_writer": true, "summary": "File content of a Standard vault, encrypted by the server."},
    {"name": "content-staging", "single_writer": true, "summary": "A resumable upload's chunk, sealed while it waits on disk."},
    {"name": "name-zk", "single_writer": true, "summary": "A zero-knowledge vault's file or folder name, encrypted in the browser."},
    {"name": "name-index-zk", "single_writer": true, "summary": "The browser's keyed index of a zero-knowledge vault's names, for exact-match lookup."},
    {"name": "envelope", "single_writer": true, "summary": "The format that holds a member's private key under their passphrase."},
    {"name": "envelope-kdf", "single_writer": true, "summary": "The passphrase key derivation an envelope names."},
    {"name": "password-hash", "single_writer": true, "summary": "The stored hash that checks a password, passcode, credential or recovery code."},
    {"name": "proof", "single_writer": false, "summary": "A proof that a request holds a key, answering a server challenge."},
    {"name": "key-check", "single_writer": false, "summary": "A value that lets a member check the vault key they hold."},
    {"name": "fingerprint", "single_writer": true, "summary": "A short digest that names a public key."},
    {"name": "field-seal", "single_writer": false, "summary": "A short text value sealed under a key the server derives from its secret."},
    {"name": "sealed-secret", "single_writer": true, "summary": "A reversible secret the server keeps, such as a mail relay password."},
    {"name": "vault-key-seal", "single_writer": false, "summary": "A Standard vault's key, sealed under its password or the master key."},
    {"name": "config-seal", "single_writer": true, "summary": "A value of the encrypted environment file, sealed under the master password."},
    {"name": "keyed-hash", "single_writer": false, "summary": "A keyed digest the server stores or compares in place of a value it must not keep."},
    {"name": "digest", "single_writer": false, "summary": "An unkeyed digest that checks content or stands in for a high-entropy token."},
    {"name": "session-token", "single_writer": true, "summary": "The signed token of a signed-in session."},
    {"name": "otp", "single_writer": true, "summary": "A one-time code of an authenticator app."},
    {"name": "audit-chain", "single_writer": true, "summary": "The linked, keyed digests that make the audit log's history checkable."},
    {"name": "resume-mac", "single_writer": true, "summary": "A per-frame tag the browser keeps locally to resume an upload."},
    {"name": "signature", "single_writer": false, "summary": "A digital signature."},
    {"name": "passkey-signature", "single_writer": false, "summary": "A signature a passkey makes when it is registered or signs someone in, which the vault verifies. The vault makes none."},
    {"name": "oidc-signature", "single_writer": false, "summary": "A signature a single sign-on provider makes on an ID token or a logout token, which the vault verifies. The vault makes none."},
    {"name": "pkce", "single_writer": true, "summary": "The PKCE method: how whoever finishes a sign-in proves it is whoever began it."},
    {"name": "push-message", "single_writer": true, "summary": "A notice the vault sends to a browser through its push service, encrypted to that browser's keys."},
    {"name": "push-signature", "single_writer": true, "summary": "The signature on each request to a push service that shows it comes from this vault, with the key the vault derives for it."},
    {"name": "call-half", "single_writer": true, "summary": "Half of the secret two browsers in a call share, sealed by each to the key the other made for that call."},
    {"name": "call-secret", "single_writer": true, "summary": "The secrets of a call, made in the browsers of the people in it: the one each two of them share, and the one everybody in a call through a media server is given."},
    {"name": "call-frame", "single_writer": true, "summary": "A frame of a call's sound or picture, sealed in the browser it is sent from and opened in the browsers it is for."},
    {"name": "call-check", "single_writer": true, "summary": "The number the people in a call compare aloud, to see that nobody stands between them."}
  ],
  "suites": [
    {
      "id": "0x0101", "name": "dv-key-p384", "kind": "key", "status": "preferred",
      "summary": "An ECDH key pair on the NIST P-384 curve, made in the browser. Member identity keys, team key pairs and per-epoch proof keys are of this type.",
      "label": "SECP384R1", "label_field": "user_keypairs.curve",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}],
      "params": {"curve": "P-384"},
      "source": ["static/js/ecc_crypto.js", "app/core/models.py"]
    },
    {
      "id": "0x0102", "name": "dv-key-mlkem1024-p384-cg", "kind": "key", "status": "allowed",
      "summary": "A hybrid key pair, ML-KEM-1024 with P-384, made in the browser from a 32-byte seed. What is sealed to it stays closed unless both halves are broken. The public key is ML-KEM's 1,568 bytes, then the 97-byte P-384 point.",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04; HPKE KEM 0x0051 in draft-ietf-hpke-pq-05"}],
      "params": {"curve": "P-384", "seed_length": 32, "public_key_length": 1665},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0103", "name": "dv-key-mlkem768-x25519", "kind": "key", "status": "reserved",
      "summary": "Reserved for a hybrid key type: ML-KEM-768 combined with X25519. The combiner is not chosen. Nothing reads or writes it.",
      "components": [{"role": "kem", "alg": "ML-KEM-768 with X25519", "spec": "FIPS 203; RFC 7748"}]
    },
    {
      "id": "0x0104", "name": "dv-key-pure-mlkem768", "kind": "key", "status": "reserved",
      "summary": "Reserved for ML-KEM-768 on its own. Nothing reads or writes it.",
      "components": [{"role": "kem", "alg": "ML-KEM-768", "spec": "FIPS 203"}]
    },
    {
      "id": "0x0105", "name": "dv-key-pure-mlkem1024", "kind": "key", "status": "reserved",
      "summary": "Reserved for ML-KEM-1024 on its own. Nothing reads or writes it.",
      "components": [{"role": "kem", "alg": "ML-KEM-1024", "spec": "FIPS 203"}]
    },
    {
      "id": "0x0106", "name": "dv-key-hqc-family", "kind": "key", "status": "reserved",
      "summary": "Holds the HQC family. A usable HQC key type gets an entry of its own that names its parameter set. Nothing reads or writes this one.",
      "components": [{"role": "kem", "alg": "HQC", "spec": "no FIPS published"}]
    },
    {
      "id": "0x0200", "name": "dv-wrap-direct-none-label", "kind": "wrap-direct", "status": "allowed",
      "summary": "A direct member-key row that holds no version-2 wrap: the label names its kind, never a format.",
      "label": "NO-V2-WRAP-DIRECT", "label_field": "vault_member_keys.wrapping_algorithm",
      "components": [
        {"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"},
        {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"},
        {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}
      ],
      "source": ["app/core/models.py"]
    },
    {
      "id": "0x0201", "name": "dv-wrap-direct-default-label", "kind": "wrap-direct", "status": "legacy-read-only",
      "summary": "The column's default label, which direct wraps written before the label was set explicitly carry. It names only the kind of wrap: a reader tells the wrap's format from its length.",
      "label": "ECDH-AES-256-GCM", "label_field": "vault_member_keys.wrapping_algorithm",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}],
      "source": ["app/core/models.py"]
    },
    {
      "id": "0x0202", "name": "dv-wrap-direct-p384-aeskw-v1", "kind": "wrap-direct", "status": "legacy-read-only",
      "summary": "The first-generation direct wrap: ECDH with the member's key, HKDF with an empty salt, then AES key wrap. It binds the recipient's key and nothing else.",
      "label": "ECDH-P384-AES-KW", "label_field": "vault_member_keys.wrapping_algorithm",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "key-wrap", "alg": "AES-256 key wrap", "spec": "RFC 3394"}],
      "params": {"hkdf_info": "vault-key-wrapping", "length": 40},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0203", "name": "dv-wrap-direct-p384-gcm-v2", "kind": "wrap-direct", "status": "preferred",
      "summary": "The version-2 direct wrap: a DVZ2 header, ECDH with the member's key, HKDF over the vault, the member and the key epoch, then AES-256-GCM with the header and context as associated data.",
      "label": "ECDH-P384-AES-GCM-DIRECT-V2", "label_field": "vault_member_keys.wrapping_algorithm",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 2, "purpose": 1, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-dek-direct-v2", "length": 68},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0204", "name": "dv-wrap-direct-mlkem1024-p384-v3", "kind": "wrap-direct", "status": "allowed",
      "summary": "The version-3 direct wrap: the vault's data key sealed to a member's hybrid key with HPKE. The seal is bound to the vault, the member, the member's key and the data-key epoch.",
      "key_suite": "dv-key-mlkem1024-p384-cg", "body": "hpke",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 3, "purpose": 1, "info_label": "dv-w3-direct", "length": 1721},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0211", "name": "dv-wrap-team-p384-aeskw-v1", "kind": "wrap-team", "status": "legacy-read-only",
      "summary": "The first-generation team data-key wrap, made by the same function as the first-generation direct wrap.",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "key-wrap", "alg": "AES-256 key wrap", "spec": "RFC 3394"}],
      "params": {"hkdf_info": "vault-key-wrapping", "length": 40},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0212", "name": "dv-wrap-team-p384-gcm-v2", "kind": "wrap-team", "status": "preferred",
      "summary": "The version-2 team data-key wrap: a DVZ2 header, ECDH with the team public key, HKDF over the vault and the key epoch, then AES-256-GCM.",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 2, "purpose": 2, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-dek-team-v2", "length": 68},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0213", "name": "dv-wrap-team-mlkem1024-p384-v3", "kind": "wrap-team", "status": "allowed",
      "summary": "The version-3 team data-key wrap: the vault's data key sealed to the team's hybrid key with HPKE, bound to the vault, the team generation and the data-key epoch.",
      "key_suite": "dv-key-mlkem1024-p384-cg", "body": "hpke",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 3, "purpose": 2, "info_label": "dv-w3-teamdek", "length": 1721},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0220", "name": "dv-wrap-teampriv-none-label", "kind": "wrap-teampriv", "status": "allowed",
      "summary": "A team private-key row that holds no version-2 wrap: the label names its kind, never a format.",
      "label": "NO-V2-WRAP-TEAMPRIV", "label_field": "vault_member_keys.wrapping_algorithm",
      "components": [
        {"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"},
        {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"},
        {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}
      ],
      "source": ["app/core/models.py"]
    },
    {
      "id": "0x0221", "name": "dv-wrap-teampriv-p384-gcm-v1", "kind": "wrap-teampriv", "status": "legacy-read-only",
      "summary": "The first-generation team private-key wrap: ECDH with the member's key, HKDF with an empty salt, then AES-256-GCM with no associated data.",
      "label": "ECDH-P384-AES-GCM-TEAMPRIV", "label_field": "vault_member_keys.wrapping_algorithm",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"hkdf_info": "team-privkey-wrapping-v1"},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0222", "name": "dv-wrap-teampriv-p384-gcm-v2", "kind": "wrap-teampriv", "status": "preferred",
      "summary": "The version-2 team private-key wrap: a DVZ2 header, ECDH with the member's key, HKDF over the vault and the member, then AES-256-GCM.",
      "label": "ECDH-P384-AES-GCM-TEAMPRIV-V2", "label_field": "vault_member_keys.wrapping_algorithm",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 2, "purpose": 3, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-teampriv-v2"},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0223", "name": "dv-wrap-teampriv-mlkem1024-p384-v3", "kind": "wrap-teampriv", "status": "allowed",
      "summary": "The version-3 team private-key wrap: the team's keys of one generation, as a list, sealed to a member's hybrid key with HPKE and bound to the vault, the member and the generation.",
      "key_suite": "dv-key-mlkem1024-p384-cg", "body": "hpke",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 3, "purpose": 3, "info_label": "dv-w3-teampriv", "min_length": 1926, "max_length": 8192},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0230", "name": "dv-wrap-index-none-label", "kind": "wrap-index", "status": "allowed",
      "summary": "A name-index key row that holds no version-2 wrap: the label names its kind, never a format.",
      "label": "NO-V2-WRAP-NAMEIDX", "label_field": "vault_member_index_keys.wrapping_algorithm",
      "components": [
        {"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"},
        {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"},
        {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}
      ],
      "source": ["app/core/models.py"]
    },
    {
      "id": "0x0231", "name": "dv-wrap-index-p384-gcm-v2", "kind": "wrap-index", "status": "preferred",
      "summary": "The name-index key wrapped to a member: a DVZ2 header, ECDH with the member's key, HKDF over the vault and the member, then AES-256-GCM. It has no epoch.",
      "label": "ECDH-P384-AES-GCM-NAMEIDX-V2", "label_field": "vault_member_index_keys.wrapping_algorithm",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 2, "purpose": 5, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-name-index-key-v2", "length": 68},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0232", "name": "dv-wrap-index-mlkem1024-p384-v3", "kind": "wrap-index", "status": "allowed",
      "summary": "The version-3 name-index key wrap: the vault's name-index key sealed to a member's hybrid key with HPKE, bound to the vault, the member and the key's version.",
      "key_suite": "dv-key-mlkem1024-p384-cg", "body": "hpke",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 3, "purpose": 5, "info_label": "dv-w3-index", "length": 1721},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0241", "name": "dv-wrap-linktoken-p384-gcm-v2", "kind": "wrap-linktoken", "status": "preferred",
      "summary": "A link's address token wrapped to its owner's key, so the owner's browser can show the link again: a DVZ2 header, the ephemeral public key, ECDH, HKDF over the link and the owner, then AES-256-GCM.",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 2, "purpose": 6, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-link-token-v2"},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0242", "name": "dv-wrap-linktoken-mlkem1024-p384-v3", "kind": "wrap-linktoken", "status": "allowed",
      "summary": "The version-3 link-token wrap: a link's token sealed to its owner's hybrid key with HPKE, bound to the kind of link, the link and the owner.",
      "key_suite": "dv-key-mlkem1024-p384-cg", "body": "hpke",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 3, "purpose": 6, "info_label": "dv-w3-link", "min_length": 1690, "max_length": 8192},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0251", "name": "dv-wrap-proofkey-gcm-v2", "kind": "wrap-proofkey", "status": "preferred",
      "summary": "A direct vault epoch's proof key, sealed under that epoch's data key: a DVZ2 header, HKDF from the data key over the vault, the epoch and the hash of the public point, then AES-256-GCM.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 2, "purpose": 7, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-key-proof-key-v2"},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0261", "name": "dv-wrap-note-p384-gcm-v4", "kind": "wrap-note", "status": "preferred",
      "summary": "A note's key wrapped by its owner to themselves: a DVZ2 header, the ephemeral public key, then AES-256-GCM under a key HKDF derives from two ECDH secrets, the ephemeral key's and the owner's own, over the note, the owner, the note's revision, both public keys and the SHA-384 of the note's sealed text.",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 4, "purpose": 8, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-note-key-v4", "length": 165},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0262", "name": "dv-wrap-note-mlkem1024-p384-v4", "kind": "wrap-note", "status": "allowed",
      "summary": "A note's key sealed by its owner to their own hybrid key with HPKE and a pre-shared key derived from that key's seed, bound to the note, the owner, the owner's key, the note's revision and the SHA-384 of the note's sealed text.",
      "key_suite": "dv-key-mlkem1024-p384-cg", "body": "hpke",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 4, "purpose": 8, "info_label": "dv-w4-note", "psk_id": "dv-w4-self", "psk_info": "dockvault-zk-self-psk-v4", "length": 1721},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0271", "name": "dv-wrap-notelink-p384-gcm-v4", "kind": "wrap-notelink", "status": "preferred",
      "summary": "The key of a public link to a note wrapped by the link's owner to themselves, so their browser can show the address again: built as a note's own, bound to the link, the owner and the SHA-384 of the link's sealed text.",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 4, "purpose": 9, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-note-link-key-v4", "length": 165},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0272", "name": "dv-wrap-notelink-mlkem1024-p384-v4", "kind": "wrap-notelink", "status": "allowed",
      "summary": "The key of a public link to a note sealed by the link's owner to their own hybrid key: built as a note's own, bound to the link, the owner, the owner's key and the SHA-384 of the link's sealed text.",
      "key_suite": "dv-key-mlkem1024-p384-cg", "body": "hpke",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 4, "purpose": 9, "info_label": "dv-w4-link", "psk_id": "dv-w4-self", "psk_info": "dockvault-zk-self-psk-v4", "length": 1721},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0281", "name": "dv-wrap-event-p384-gcm-v4", "kind": "wrap-event", "status": "allowed",
      "summary": "The key of an event of the calendar, wrapped by who writes the event to one of its people: built as a copy of a note's. The web app's library makes and reads it; no page writes one yet.",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 4, "purpose": 10, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-event-key-v4", "length": 165},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0291", "name": "dv-wrap-answer-p384-gcm-v4", "kind": "wrap-answer", "status": "allowed",
      "summary": "The key of an answer to an invitation, wrapped by who answers to the organiser and to themselves: built as a copy of a note's. The web app's library makes and reads it; no page writes one yet.",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 4, "purpose": 11, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-answer-key-v4", "length": 165},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x02a1", "name": "dv-wrap-book-p384-gcm-v4", "kind": "wrap-book", "status": "allowed",
      "summary": "The key of a person's own calendar, wrapped to themselves and never to anybody else: built as a copy of a note's. The web app's library makes and reads it; no page writes one yet.",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 4, "purpose": 12, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-book-key-v4", "length": 165},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x02b1", "name": "dv-wrap-roster-p384-gcm-v4", "kind": "wrap-roster", "status": "allowed",
      "summary": "The key of the list of who is in an event, wrapped by its organiser to themselves and never to anybody else: built as a copy of a note's. The web app's library makes and reads it; no page writes one yet.",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 4, "purpose": 17, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-roster-key-v4", "length": 165},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x02c1", "name": "dv-wrap-notecopy-p384-gcm-v4", "kind": "wrap-notecopy", "status": "allowed",
      "summary": "The key of a copy of a note wrapped by the person who sends it to the person who gets it: built as a note's own, with the sender's key pair and the recipient's public key for the second ECDH secret. Read by the web app's library; no page writes one yet.",
      "key_suite": "dv-key-p384", "body": "kem-dem",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 4, "purpose": 15, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-note-copy-key-v4", "length": 165},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x02d1", "name": "dv-call-half-mlkem1024-p384-v1", "kind": "call-half", "status": "preferred",
      "summary": "Half of the secret two browsers in a call share: 32 random bytes sealed with HPKE to the hybrid key the other browser made for this call. The seal is bound to the call, both people, both keys, the connection's number and, between two people, the sender's connection certificate. Nothing stores it, and the private key goes when the call ends.",
      "key_suite": "dv-key-mlkem1024-p384-cg", "body": "hpke",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"info_label": "dv-call-half", "half_length": 32},
      "source": ["static/js/call_keys.js", "static/js/call_primitives.js"]
    },
    {
      "id": "0x02d2", "name": "dv-call-secret-sha384-gcm-v1", "kind": "call-secret", "status": "preferred",
      "summary": "The secrets of a call. Two browsers derive the one they share from both halves, bound to a hash of everything the two seals named. In a call through a media server one browser makes the call's secret and seals it for each other browser under a key derived from the secret the two share and bound to a hash of the list of who is in the call; a mark derived from a secret tells whether two browsers hold the same one.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "hash", "alg": "SHA-384", "spec": "FIPS 180-4"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"pair_label": "dv-call-pair v1", "secret_label": "dv-call-secret v1", "list_label": "dv-call-list v1", "mark_label": "dv-call-mark v1", "secret_length": 32, "mark_length": 16},
      "source": ["static/js/call_keys.js", "static/js/call_primitives.js"]
    },
    {
      "id": "0x0301", "name": "dv-content-zk-gcm-legacy", "kind": "content-zk", "status": "legacy-read-only",
      "summary": "The first zero-knowledge content format: one AES-256-GCM operation over the whole file under the data key, a random IV in front, and no associated data.",
      "components": [{"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0302", "name": "dv-content-zk-gcm-v2", "kind": "content-zk", "status": "preferred",
      "summary": "Version-2 zero-knowledge content: a 28-byte header, then chunks each sealed with AES-256-GCM under a key derived from the data key, bound to the vault, the object, the epoch, the write and the chunk's position.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 2, "purpose": 4, "hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-content-v2", "header_length": 28},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0311", "name": "dv-content-server-fernet-stream", "kind": "content-server", "status": "legacy-read-only",
      "summary": "The first Standard-vault content format: a stream of Fernet tokens under the deployment key, with no binding to the vault or the file.",
      "components": [{"role": "aead", "alg": "Fernet (AES-128-CBC with HMAC-SHA256)", "spec": "Fernet specification"}],
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0312", "name": "dv-content-server-gcm-0x10", "kind": "content-server", "status": "legacy-read-only",
      "summary": "Standard-vault content format 0x10: AES-256-GCM records under a per-file key derived from the deployment key, each bound to its vault, file and position.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"magic": "DockVault", "version": 16, "root_salt": "dockvault-gcm-chunk-stream-key-v1", "root_info": "at-rest-content", "subkey_salt": "dockvault-gcm-chunk-subkey-v1", "aad_domain": "dockvault-chunk-aad-v1"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0313", "name": "dv-content-server-gcm-0x20", "kind": "content-server", "status": "preferred",
      "summary": "Standard-vault content format 0x20: the 0x10 records bound also to the write, and an authenticated terminal record that binds the record count and the length, so a cut file fails.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"magic": "DockVault", "version": 32, "root_salt": "dockvault-gcm-chunk-stream-key-v1", "root_info": "at-rest-content", "subkey_salt": "dockvault-gcm-chunk-subkey-v1", "aad_domain": "dockvault-chunk-aad-v2", "terminal_domain": "dockvault-terminal-aad-v2"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0314", "name": "dv-content-server-gcm-sha384", "kind": "content-server", "status": "reserved",
      "summary": "Reserved for a Standard-vault content format whose per-file keys are derived with HKDF-SHA384, its records sealed with AES-256-GCM. Nothing reads or writes it.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}]
    },
    {
      "id": "0x0321", "name": "dv-content-staging-gcm-v1", "kind": "content-staging", "status": "preferred",
      "summary": "A staged upload chunk: AES-256-GCM records under a per-session key derived from the deployment key, each bound to the session, the chunk and the record.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"magic": "DVUPLD1\u0000", "hkdf_salt": "dockvault-upload-stage-v1", "aad_prefix": "dockvault-upload-stage:"},
      "source": ["app/core/upload_chunk_crypto.py"]
    },
    {
      "id": "0x0331", "name": "dv-push-message-aes128gcm", "kind": "push-message", "status": "preferred",
      "summary": "A notice to a browser, as web push fixes it for every browser: ECDH on P-256 with the browser's public key and a new key pair for each notice, HKDF-SHA256 with the 16-byte secret the browser shares only with this server, and one AES-128-GCM record padded to one size for every notice.",
      "components": [{"role": "kem", "alg": "ECDH P-256", "spec": "RFC 8291 section 3.1"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 8291 section 3.4; RFC 5869"}, {"role": "aead", "alg": "AES-128-GCM", "spec": "RFC 8188; NIST SP 800-38D"}],
      "params": {"content_encoding": "aes128gcm", "record_content_bytes": 1024},
      "source": ["app/core/web_push.py"]
    },
    {
      "id": "0x0341", "name": "dv-call-frame-sframe-gcm-v1", "kind": "call-frame", "status": "preferred",
      "summary": "One frame of a call's sound or picture, sealed as SFrame does with its suite 0x0005: HKDF-SHA512 and AES-256-GCM. The base key of each sender is derived from the call's secret with HKDF-SHA384, bound to the call, the list of who is in it and the sender's key; the seal is bound to the source, so a screen is never taken for a camera.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "kdf", "alg": "HKDF-SHA512", "spec": "RFC 9605 section 4.4.2; RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "RFC 9605 section 4.5; NIST SP 800-38D"}],
      "params": {"direct_label": "dv-call-direct v1", "sender_label": "dv-call-sender v1", "sframe_suite": 5},
      "source": ["static/js/call_frames.worker.js"]
    },
    {
      "id": "0x0401", "name": "dv-name-zk-gcm-v1", "kind": "name-zk", "status": "legacy-read-only",
      "summary": "A zero-knowledge name sealed with AES-256-GCM under the data key, bound to the vault, the field and the epoch but not to the object.",
      "label": "zk1:", "label_field": "enc_name and enc_mime columns, as a prefix of the value",
      "components": [{"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"aad_prefix": "dv-zk-name-v1|"},
      "source": ["static/js/ecc_crypto.js", "app/core/security.py"]
    },
    {
      "id": "0x0402", "name": "dv-name-zk-gcm-v2", "kind": "name-zk", "status": "preferred",
      "summary": "A zero-knowledge name sealed with AES-256-GCM under the data key, bound to the vault, the field, the epoch and the object.",
      "label": "zk2:", "label_field": "enc_name and enc_mime columns, as a prefix of the value",
      "components": [{"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"aad_prefix": "dv-zk-name-v2|"},
      "source": ["static/js/ecc_crypto.js", "app/core/security.py"]
    },
    {
      "id": "0x0411", "name": "dv-name-index-zk-dek-v1", "kind": "name-index-zk", "status": "preferred",
      "summary": "The keyed index of a zero-knowledge name under a key derived from the epoch's data key, so it changes when the vault is rekeyed.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_salt": "dv-zk-name-bi-v1"},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0412", "name": "dv-name-index-zk-idxkey-v1", "kind": "name-index-zk", "status": "allowed",
      "summary": "The keyed index of a zero-knowledge name under the vault's name-index key, which does not change on a rekey. The browser matches with it; it is not yet what is stored.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_salt": "dv-zk-name-bi-idxkey-v1"},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0413", "name": "dv-name-index-zk-sha384-v2", "kind": "name-index-zk", "status": "reserved",
      "summary": "Reserved for the next keyed index of zero-knowledge names: HMAC-SHA384 under a key derived with HKDF-SHA384. Nothing reads or writes it.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA384", "spec": "RFC 2104"}]
    },
    {
      "id": "0x0501", "name": "dv-envelope-legacy", "kind": "envelope", "status": "preferred",
      "summary": "The unversioned private-key envelope this build writes: the encrypted key, a salt and an iteration count, under a PBKDF2 key, with AES-256-GCM and no associated data.",
      "components": [{"role": "kdf", "alg": "PBKDF2-HMAC-SHA256", "spec": "RFC 8018"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"iterations": 600000},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0502", "name": "dv-envelope-v1", "kind": "envelope", "status": "allowed",
      "summary": "The version-1 private-key envelope: named KDF, work factor and cipher, with its fields bound as associated data. Every build reads it; its writer is off by a source switch.",
      "components": [{"role": "kdf", "alg": "PBKDF2-HMAC-SHA256", "spec": "RFC 8018"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 1, "aad_label": "dockvault-private-key-envelope-v1", "cipher": "AES-256-GCM"},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0503", "name": "dv-envelope-v2", "kind": "envelope", "status": "allowed",
      "summary": "The version-2 private-key envelope: a typed list of key records under a key that a passphrase slot opens, with the KDF named by an envelope-kdf suite. Every build reads it; the web app writes it beside a post-quantum key, on a server that keeps one.",
      "components": [{"role": "kdf", "alg": "named by an envelope-kdf suite"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"version": 2, "reader_floor": 600000, "reader_ceiling": 10000000},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0511", "name": "dv-envkdf-pbkdf2-sha256", "kind": "envelope-kdf", "status": "preferred",
      "summary": "PBKDF2 with HMAC-SHA256 at 600,000 iterations for new envelopes. A version-1 envelope names it in its kdf field.",
      "label": "PBKDF2-SHA256", "label_field": "kdf field of a version-1 private-key envelope",
      "components": [{"role": "kdf", "alg": "PBKDF2-HMAC-SHA256", "spec": "RFC 8018"}],
      "params": {"iterations": 600000},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0512", "name": "dv-envkdf-pbkdf2-sha512", "kind": "envelope-kdf", "status": "reserved",
      "summary": "Reserved for PBKDF2 with HMAC-SHA512, at no fewer than 600,000 iterations. Nothing reads or writes it.",
      "components": [{"role": "kdf", "alg": "PBKDF2-HMAC-SHA512", "spec": "RFC 8018"}]
    },
    {
      "id": "0x0513", "name": "dv-envkdf-argon2id", "kind": "envelope-kdf", "status": "reserved",
      "summary": "Reserved for Argon2id as an envelope KDF. Nothing reads or writes it.",
      "components": [{"role": "kdf", "alg": "Argon2id", "spec": "RFC 9106"}]
    },
    {
      "id": "0x0601", "name": "dv-pwhash-argon2id-v19", "kind": "password-hash", "status": "preferred",
      "summary": "Argon2id, version 19, for sign-in passwords, vault and link passwords, passcodes, temporary credentials and recovery codes.",
      "label": "$argon2id$v=19$", "label_field": "PHC string of a stored password hash, as a prefix",
      "components": [{"role": "password-hash", "alg": "Argon2id", "spec": "RFC 9106"}],
      "params": {"time_cost": 3, "memory_cost": 65536, "parallelism": 4, "hash_len": 32, "salt_len": 16},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0602", "name": "dv-pwhash-pbkdf2-sha512", "kind": "password-hash", "status": "reserved",
      "summary": "Reserved for PBKDF2 with HMAC-SHA512 as a stored password hash, beside Argon2id. Nothing reads or writes it.",
      "components": [{"role": "password-hash", "alg": "PBKDF2-HMAC-SHA512", "spec": "RFC 8018"}]
    },
    {
      "id": "0x0701", "name": "dv-proof-key-change-v1", "kind": "proof", "status": "preferred",
      "summary": "The key proof a change to a zero-knowledge vault's keys carries: for each role, HMAC-SHA256 under HKDF of ECDH between the role's key and the server's one-time key, over a SHA-256 transcript of the request.",
      "key_suite": "dv-key-p384",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}, {"role": "hash", "alg": "SHA-256", "spec": "FIPS 180-4"}],
      "params": {"hkdf_salt": "dv-zk-key-proof-v1", "transcript_label": "dockvault-zk-key-proof-v1"},
      "source": ["static/js/ecc_crypto.js", "app/services/zk_key_proof.py"]
    },
    {
      "id": "0x0702", "name": "dv-proof-registration-v1", "kind": "proof", "status": "preferred",
      "summary": "The proof of possession a key registration carries: HMAC-SHA256 under HKDF of ECDH between the new key and the server's one-time key.",
      "key_suite": "dv-key-p384",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_salt": "dv-ecc-pop-v1", "hkdf_info": "registration-pop"},
      "source": ["static/js/ecc_crypto.js", "app/services/ecc_pop.py"]
    },
    {
      "id": "0x0703", "name": "dv-proof-key-update-v1", "kind": "proof", "status": "preferred",
      "summary": "The proof of possession a replacement of the private-key envelope carries, in a domain of its own.",
      "key_suite": "dv-key-p384",
      "components": [{"role": "kem", "alg": "ECDH P-384", "spec": "NIST SP 800-56A"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}, {"role": "hash", "alg": "SHA-256", "spec": "FIPS 180-4"}],
      "params": {"hkdf_salt": "dv-ecc-update-pop-v1", "hkdf_info": "private-key-update-pop", "transcript_label": "dockvault-private-key-update-pop-v1"},
      "source": ["static/js/ecc_crypto.js", "app/services/ecc_update_pop.py"]
    },
    {
      "id": "0x0704", "name": "dv-proof-key-change-kem-v2", "kind": "proof", "status": "reserved",
      "summary": "Reserved for a key proof keyed by a KEM: the server seals a challenge to a hybrid proof key and the answer is a MAC keyed from the opened challenge. Nothing reads or writes it.",
      "key_suite": "dv-key-mlkem1024-p384-cg",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA384", "spec": "RFC 2104"}]
    },
    {
      "id": "0x0705", "name": "dv-proof-registration-hybrid-v1", "kind": "proof", "status": "allowed",
      "summary": "The proof of possession a hybrid key registration carries: the server seals a fresh 32-byte challenge to the new key with HPKE, and the answer is HMAC-SHA384 under the opened challenge over an account-scoped context.",
      "key_suite": "dv-key-mlkem1024-p384-cg", "body": "hpke",
      "components": [{"role": "kem", "alg": "MLKEM1024-P384", "spec": "draft-irtf-cfrg-concrete-hybrid-kems-04"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}, {"role": "mac", "alg": "HMAC-SHA384", "spec": "RFC 2104"}],
      "params": {"info_label": "dv-w3-pop", "challenge_length": 32},
      "source": ["static/js/ecc_crypto.js", "app/services/hybrid_keys.py"]
    },
    {
      "id": "0x0711", "name": "dv-keycheck-dek-v1", "kind": "key-check", "status": "preferred",
      "summary": "A direct epoch's key check: HMAC-SHA256 under a key derived from the epoch's data key, over the vault and the epoch.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "label": "dockvault-zk-dek-check-v1"},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0712", "name": "dv-keycheck-lineage-v1", "kind": "key-check", "status": "preferred",
      "summary": "A rotation's lineage tag: HMAC-SHA256 under a key derived from the previous epoch's data key, over what the rotation installs.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "label": "dockvault-zk-key-lineage-v1"},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0721", "name": "dv-fingerprint-p384-sha256", "kind": "fingerprint", "status": "preferred",
      "summary": "The fingerprint the server stores at key registration: the first 16 hex digits of SHA-256 over the compressed public point.",
      "key_suite": "dv-key-p384",
      "components": [{"role": "hash", "alg": "SHA-256", "spec": "FIPS 180-4"}],
      "source": ["app/api/ecc_router.py"]
    },
    {
      "id": "0x0722", "name": "dv-fingerprint-p384-raw-sha256", "kind": "fingerprint", "status": "allowed",
      "summary": "The browser library's fingerprint: the first 16 hex digits of SHA-256 over the uncompressed public point. Nothing stores it.",
      "key_suite": "dv-key-p384",
      "components": [{"role": "hash", "alg": "SHA-256", "spec": "FIPS 180-4"}],
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0723", "name": "dv-fingerprint-sha384", "kind": "fingerprint", "status": "allowed",
      "summary": "A SHA-384 fingerprint of a public key together with its key type, and of a person's keys together, for two people to compare. The first 20 bytes are shown, as 40 hex digits.",
      "components": [{"role": "hash", "alg": "SHA-384", "spec": "FIPS 180-4"}],
      "params": {"shown_bytes": 20},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0724", "name": "dv-call-check-sha384-v1", "kind": "call-check", "status": "preferred",
      "summary": "The check by voice: every browser in the call first promises a random value by its SHA-384 hash and then shows it; each person has a number of eight digits, which comes from a SHA-384 hash over the call, the round, everybody's name and key as this browser holds them, all the values and whose number it is. Whoever stands between two people makes the numbers differ, all but once in a hundred million rounds.",
      "components": [{"role": "hash", "alg": "SHA-384", "spec": "FIPS 180-4"}],
      "params": {"people_label": "dv-call-people v1", "promise_label": "dv-call-check v1", "code_label": "dv-call-code v1", "digits": 8},
      "source": ["static/js/call_keys.js", "static/js/call_primitives.js"]
    },
    {
      "id": "0x0731", "name": "dv-pkce-s256", "kind": "pkce", "status": "preferred",
      "summary": "PKCE with the S256 method: the challenge is SHA-256 over the verifier, in base64url. The vault sends it to a single sign-on provider, and checks it when the desktop app finishes a sign-in. The plain method is never sent and never accepted.",
      "label": "S256", "label_field": "code_challenge_method of an authorization request to a provider",
      "components": [{"role": "hash", "alg": "SHA-256", "spec": "RFC 7636 section 4.2; FIPS 180-4"}],
      "source": ["app/services/oidc_client.py", "app/core/sign_in_codes.py"]
    },
    {
      "id": "0x0801", "name": "dv-seal-name-server-v1", "kind": "field-seal", "status": "preferred",
      "summary": "A Standard vault's file or folder name, or MIME type: AES-256-GCM under a per-object key derived from the deployment key, bound to the field, the vault and the object.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"root_salt": "dockvault-name-enc-key-v1", "root_info": "filename-mime", "object_salt": "dockvault-name-obj-v1", "aad_prefix": "dockvault-field:"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0802", "name": "dv-seal-note-v1", "kind": "field-seal", "status": "preferred",
      "summary": "A note's title or body, or a note link's snapshot: AES-256-GCM under a per-row key derived from the deployment key, bound to the field and the row.",
      "label": "nenc1:", "label_field": "note title and body columns, as a prefix of the value",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"root_salt": "dockvault-note-enc-key-v1", "root_info": "note-title-body", "object_salt": "dockvault-note-obj-v1", "aad_prefix": "dockvault-note-field:"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0803", "name": "dv-seal-case-v1", "kind": "field-seal", "status": "preferred",
      "summary": "The free text of compliance access: AES-256-GCM under a per-case key derived from the deployment key, bound to the field and the row.",
      "label": "cenc1:", "label_field": "compliance text columns, as a prefix of the value",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"root_salt": "dockvault-case-enc-key-v1", "root_info": "compliance-case-text", "object_salt": "dockvault-case-obj-v1", "aad_prefix": "dockvault-case-field:"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0804", "name": "dv-seal-erased-name-v1", "kind": "field-seal", "status": "preferred",
      "summary": "The name an erase request removes, as the request keeps it: AES-256-GCM under a key derived from the deployment key, bound to the request.",
      "label": "en1:", "label_field": "erase_requests name token, as a prefix of the value",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"hkdf_salt": "dockvault-erase-name-v1", "hkdf_info": "erase-name", "aad_label": "dvaudit-erase-name-v1\u0000"},
      "source": ["app/core/person_erase.py"]
    },
    {
      "id": "0x0805", "name": "dv-seal-upload-marker-v1", "kind": "field-seal", "status": "preferred",
      "summary": "The final name of an upload in flight, in its short-lived cache marker: AES-256-GCM under a key derived from the file-name key, bound to the vault and the folder.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"hkdf_salt": "dockvault-upload-marker-v1", "aad_prefix": "dockvault-upload-marker-aad:"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0806", "name": "dv-seal-chat-v1", "kind": "field-seal", "status": "preferred",
      "summary": "A chat message's text, a group's name, what a message says of its attachment, and a secure room's name: AES-256-GCM under a per-row key derived from the deployment key, bound to the field and the row.",
      "label": "chenc1:", "label_field": "chat text and room name columns, as a prefix of the value",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"root_salt": "dockvault-chat-enc-key-v1", "root_info": "chat-text", "object_salt": "dockvault-chat-obj-v1", "aad_prefix": "dockvault-chat-field:"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0807", "name": "dv-seal-item-key-v1", "kind": "field-seal", "status": "preferred",
      "summary": "The server's copy of the key of an item a browser sealed, where the vault may read the item too: AES-256-GCM under a per-item key derived from the deployment key, bound to the kind of item, the item, its revision, the holder and the SHA-384 of the sealed text it opens.",
      "label": "ikey1:", "label_field": "item_key_copies.sealed_key, as a prefix of the value",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"root_salt": "dockvault-item-key-enc-key-v1", "root_info": "item-key", "object_salt": "dockvault-item-key-obj-v1", "aad_prefix": "dockvault-item-key:"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0811", "name": "dv-sealed-secret-fernet", "kind": "sealed-secret", "status": "preferred",
      "summary": "A reversible secret sealed with Fernet under the deployment key: the mail relay password, the second-factor secret, the key canary, a single sign-on provider's client secret, the ID token kept to end a person's session at the provider, and the one-time private keys of the key registration, key update and key proof challenges.",
      "components": [{"role": "aead", "alg": "Fernet (AES-128-CBC with HMAC-SHA256)", "spec": "Fernet specification"}],
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0812", "name": "dv-sealed-secret-aes256gcm-v1", "kind": "sealed-secret", "status": "allowed",
      "summary": "A reversible secret sealed with AES-256-GCM under a key derived for each key version from the deployment key, bound to its header and to the purpose of the place it is kept. Every build reads it beside Fernet; no build writes it yet.",
      "label": "dvss1:", "label_field": "the sealed-secret columns and stores, as a prefix of the value",
      "components": [{"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
      "params": {"kdf": "HKDF-SHA256", "hkdf_salt": "dockvault-sealed-secret-v1", "hkdf_info_prefix": "dockvault-sealed-secret-key:", "max_plaintext_bytes": 65536},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0821", "name": "dv-vault-key-seal-password-v1", "kind": "vault-key-seal", "status": "preferred",
      "summary": "A password-protected Standard vault's key, sealed with Fernet under a key derived from the vault password. New seals use 600,000 iterations; a reader uses the count stored with the seal.",
      "label": "password", "label_field": "method in vaults.key_encryption_metadata",
      "components": [{"role": "kdf", "alg": "PBKDF2-HMAC-SHA256", "spec": "RFC 8018"}, {"role": "aead", "alg": "Fernet (AES-128-CBC with HMAC-SHA256)", "spec": "Fernet specification"}],
      "params": {"iterations": 600000},
      "source": ["app/core/vault_key_utils.py"]
    },
    {
      "id": "0x0822", "name": "dv-vault-key-seal-master-v1", "kind": "vault-key-seal", "status": "preferred",
      "summary": "A Standard vault's key with no password, sealed with Fernet under the master key.",
      "label": "master_key", "label_field": "method in vaults.key_encryption_metadata",
      "components": [{"role": "aead", "alg": "Fernet (AES-128-CBC with HMAC-SHA256)", "spec": "Fernet specification"}],
      "source": ["app/core/vault_key_utils.py"]
    },
    {
      "id": "0x0823", "name": "dv-vault-key-seal-password-v2", "kind": "vault-key-seal", "status": "reserved",
      "summary": "Reserved for a password-protected Standard vault's key sealed with AES-256-GCM under a key derived from the vault password with PBKDF2-HMAC-SHA512. Nothing reads or writes it.",
      "components": [{"role": "kdf", "alg": "PBKDF2-HMAC-SHA512", "spec": "RFC 8018"}, {"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}]
    },
    {
      "id": "0x0824", "name": "dv-vault-key-seal-master-v2", "kind": "vault-key-seal", "status": "reserved",
      "summary": "Reserved for a Standard vault's key with no password, sealed with AES-256-GCM under the master key. Nothing reads or writes it.",
      "components": [{"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}]
    },
    {
      "id": "0x0831", "name": "dv-config-seal-pbkdf2-fernet", "kind": "config-seal", "status": "preferred",
      "summary": "A value of the optional encrypted environment file, sealed with Fernet under a key derived from the master password and its salt.",
      "components": [{"role": "kdf", "alg": "PBKDF2-HMAC-SHA256", "spec": "RFC 8018"}, {"role": "aead", "alg": "Fernet (AES-128-CBC with HMAC-SHA256)", "spec": "Fernet specification"}],
      "params": {"iterations": 600000},
      "source": ["app/core/startup_security.py"]
    },
    {
      "id": "0x0901", "name": "dv-mac-name-index-server-v1", "kind": "keyed-hash", "status": "preferred",
      "summary": "A Standard vault's keyed name index: HMAC-SHA256 of the exact name under a per-vault key derived from the deployment key.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"root_salt": "dockvault-name-bi-key-v1", "root_info": "filename-blind-index", "vault_salt": "dockvault-name-bi-vault-v1"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0902", "name": "dv-mac-upload-marker-lock-v1", "kind": "keyed-hash", "status": "preferred",
      "summary": "The cache key that locks an upload's final name in its folder: HMAC-SHA256 under a key derived from the name-index key, bound to the vault and the folder.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_salt": "dockvault-upload-marker-bi-v1"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0903", "name": "dv-mac-content-etag-v1", "kind": "keyed-hash", "status": "preferred",
      "summary": "A file's entity tag: HMAC-SHA256 of its content checksum under a per-file key derived from the deployment key.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_salt": "dockvault-content-mac-v1"},
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0904", "name": "dv-mac-signin-name-v1", "kind": "keyed-hash", "status": "preferred",
      "summary": "The stand-in for a name typed at sign-in in the failed-sign-in counters: 32 hex digits of HMAC-SHA256 under the log pepper or the session secret.",
      "components": [{"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"key_label": "|sign-in-name-key"},
      "source": ["app/core/name_keys.py"]
    },
    {
      "id": "0x0905", "name": "dv-mac-audit-fingerprint-v1", "kind": "keyed-hash", "status": "preferred",
      "summary": "A value the audit log keeps only as a fingerprint: HMAC-SHA256 under a per-purpose key derived from the fingerprint key or the deployment key.",
      "label": "fp1:", "label_field": "audit log values kept as a fingerprint, as a prefix",
      "components": [{"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"key_label": "dockvault audit fingerprint key", "derived_key_label": "dockvault audit fingerprint key, derived from the encryption key", "key_id_label": "dockvault audit fingerprint key id"},
      "source": ["app/core/audit_fingerprints.py"]
    },
    {
      "id": "0x0906", "name": "dv-mac-code-pepper-v1", "kind": "keyed-hash", "status": "preferred",
      "summary": "A stored one-time code, email change code or invitation token: HMAC-SHA256 under a server pepper.",
      "components": [{"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "source": ["app/core/otp_service.py", "app/core/email_change.py", "app/core/invitations.py"]
    },
    {
      "id": "0x0907", "name": "dv-mac-unlock-receipt-v1", "kind": "keyed-hash", "status": "preferred",
      "summary": "A vault unlock receipt: an expiry and HMAC-SHA256 over its purpose, the sign-in, the vault, the user, the expiry and a digest of the vault password's hash, under a key derived from the deployment key.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_salt": "dockvault-vault-unlock-receipt-v1", "hkdf_info": "vault-unlock-receipt", "mac_label": "dvunlock-receipt-v1\u0000"},
      "source": ["app/core/vault_unlock_receipts.py"]
    },
    {
      "id": "0x0908", "name": "dv-mac-push-call-tag-v1", "kind": "keyed-hash", "status": "preferred",
      "summary": "The tag of a call's notices to a device whose sign-in has ended: 16 hex characters of HMAC-SHA256 of the call's id, under that device's key, HMAC-SHA256 of its id under a key derived from the deployment key by HKDF-SHA256. One call's notices replace each other on that device and never another call's; the tag names no call, and differs on every device. The page of that device's own sign-in is given its key, to close the ring of a call it took.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_info": "dockvault web push call tag v1", "tag_prefix": "ended-call-", "tag_hex": 16},
      "source": ["app/core/web_push.py", "app/core/push_notices.py", "static/js/push.js"]
    },
    {
      "id": "0x0909", "name": "dv-mac-vault-receipt-v1", "kind": "keyed-hash", "status": "preferred",
      "summary": "A receipt for a vault's password, sent in its place: when the password was typed, when the receipt was given, its end and its latest end, a keyed mark of the vault password's hash, and HMAC-SHA256 over the kind of receipt, the sign-in, the vault, the user and these, under a key derived from the deployment key.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_salt": "dockvault-vault-receipt-v1", "hkdf_info": "vault-receipt", "mac_label": "dvvault-receipt-v1\u0000", "mark_label": "dvvault-receipt-mark-v1\u0000"},
      "source": ["app/core/vault_receipts.py"]
    },
    {
      "id": "0x0911", "name": "dv-digest-content-sha256", "kind": "digest", "status": "preferred",
      "summary": "SHA-256 of a file's plaintext, which the server checks after it decrypts a file.",
      "components": [{"role": "hash", "alg": "SHA-256", "spec": "FIPS 180-4"}],
      "source": ["app/core/security.py"]
    },
    {
      "id": "0x0912", "name": "dv-digest-token-sha256", "kind": "digest", "status": "preferred",
      "summary": "SHA-256 of a high-entropy bearer token, stored in its place for lookup: sessions, device secrets, link tokens, and the one-time code and the browser tab's verifier that finish a single sign-on.",
      "components": [{"role": "hash", "alg": "SHA-256", "spec": "FIPS 180-4"}],
      "source": ["app/core/session_hash_utils.py", "app/core/security.py", "app/core/notelink_token_migration.py", "app/core/sign_in_codes.py", "app/core/sso_state.py", "app/services/sso_sign_in.py", "app/api/sso_router.py", "static/js/sso.js"]
    },
    {
      "id": "0x0913", "name": "dv-digest-vault-password-sha256", "kind": "digest", "status": "preferred",
      "summary": "SHA-256 of a vault's stored password hash, which changes when the password changes and so voids what was proved against the old one.",
      "components": [{"role": "hash", "alg": "SHA-256", "spec": "FIPS 180-4"}],
      "source": ["app/core/security.py", "app/core/vault_unlock_receipts.py", "app/core/vault_receipts.py"]
    },
    {
      "id": "0x0914", "name": "dv-digest-export-sha256", "kind": "digest", "status": "preferred",
      "summary": "SHA-256 of an audit archive's payload and of each file of a case export, as their seals and manifests bind them.",
      "components": [{"role": "hash", "alg": "SHA-256", "spec": "FIPS 180-4"}],
      "source": ["app/core/audit_archive_format.py", "app/core/case_export.py"]
    },
    {
      "id": "0x0915", "name": "dv-digest-erase-subject-v1", "kind": "digest", "status": "preferred",
      "summary": "The commitment an erase request carries: SHA-256 over the request, a random value and the name.",
      "components": [{"role": "hash", "alg": "SHA-256", "spec": "FIPS 180-4"}],
      "params": {"label": "dvaudit-erase-subject-v1\u0000"},
      "source": ["app/core/person_erase.py"]
    },
    {
      "id": "0x0a01", "name": "dv-jwt-hs256", "kind": "session-token", "status": "preferred",
      "summary": "A session token signed with HMAC-SHA256, the default.",
      "label": "HS256", "label_field": "alg in the session token's header",
      "components": [{"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 7518"}],
      "source": ["app/core/config.py", "app/core/security.py"]
    },
    {
      "id": "0x0a02", "name": "dv-jwt-hs384", "kind": "session-token", "status": "allowed",
      "summary": "A session token signed with HMAC-SHA384, when JWT_ALGORITHM selects it.",
      "label": "HS384", "label_field": "alg in the session token's header",
      "components": [{"role": "mac", "alg": "HMAC-SHA384", "spec": "RFC 7518"}],
      "source": ["app/core/config.py", "app/core/security.py"]
    },
    {
      "id": "0x0a03", "name": "dv-jwt-hs512", "kind": "session-token", "status": "allowed",
      "summary": "A session token signed with HMAC-SHA512, when JWT_ALGORITHM selects it.",
      "label": "HS512", "label_field": "alg in the session token's header",
      "components": [{"role": "mac", "alg": "HMAC-SHA512", "spec": "RFC 7518"}],
      "source": ["app/core/config.py", "app/core/security.py"]
    },
    {
      "id": "0x0a11", "name": "dv-totp-sha1", "kind": "otp", "status": "preferred",
      "summary": "Time-based one-time codes: HMAC-SHA1, six digits, a 30-second step.",
      "components": [{"role": "mac", "alg": "HMAC-SHA1", "spec": "RFC 6238"}],
      "params": {"digits": 6, "period": 30},
      "source": ["app/core/second_factor.py"]
    },
    {
      "id": "0x0b01", "name": "dv-audit-chain-v1", "kind": "audit-chain", "status": "preferred",
      "summary": "Audit chain format 1: SHA-256 links over each record and the link before it, an HMAC-SHA256 over each link, under a key derived from the chain key or the deployment key.",
      "components": [{"role": "hash", "alg": "SHA-256", "spec": "FIPS 180-4"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}, {"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}],
      "params": {"format": 1, "key_salt": "dockvault-audit-chain-key-v1", "key_info": "audit-chain-v1"},
      "source": ["app/core/audit_chain_format.py"]
    },
    {
      "id": "0x0b02", "name": "dv-audit-chain-v2", "kind": "audit-chain", "status": "reserved",
      "summary": "Reserved for audit chain format 2: SHA-384 links over each record and the link before it, and an HMAC-SHA384 over each link, under a key derived with HKDF-SHA384. Nothing reads or writes it.",
      "components": [{"role": "hash", "alg": "SHA-384", "spec": "FIPS 180-4"}, {"role": "mac", "alg": "HMAC-SHA384", "spec": "RFC 2104"}, {"role": "kdf", "alg": "HKDF-SHA384", "spec": "RFC 5869"}]
    },
    {
      "id": "0x0b11", "name": "dv-resume-frame-mac-v1", "kind": "resume-mac", "status": "preferred",
      "summary": "The tag the browser keeps for each written frame of a resumable zero-knowledge upload: HMAC-SHA256 under a key derived from the data key. It never leaves the browser.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "mac", "alg": "HMAC-SHA256", "spec": "RFC 2104"}],
      "params": {"hkdf_salt": "dockvault-zk-envelope-v2-salt-01", "hkdf_info": "dockvault-zk-resume-frame-mac-v1"},
      "source": ["static/js/ecc_crypto.js"]
    },
    {
      "id": "0x0c01", "name": "dv-sig-ecdsa-p384-sha384", "kind": "signature", "status": "reserved",
      "summary": "Reserved for ECDSA on P-384 with SHA-384. Nothing signs or verifies with it.",
      "components": [{"role": "signature", "alg": "ECDSA P-384 with SHA-384", "spec": "FIPS 186-5"}]
    },
    {
      "id": "0x0c02", "name": "dv-sig-mldsa65", "kind": "signature", "status": "reserved",
      "summary": "Reserved for ML-DSA-65. Nothing signs or verifies with it.",
      "components": [{"role": "signature", "alg": "ML-DSA-65", "spec": "FIPS 204"}]
    },
    {
      "id": "0x0c03", "name": "dv-sig-mldsa87", "kind": "signature", "status": "reserved",
      "summary": "Reserved for ML-DSA-87. Nothing signs or verifies with it.",
      "components": [{"role": "signature", "alg": "ML-DSA-87", "spec": "FIPS 204"}]
    },
    {
      "id": "0x0c04", "name": "dv-sig-composite-mldsa65-ecdsa-p384", "kind": "signature", "status": "reserved",
      "summary": "Reserved for the composite of ML-DSA-65 and ECDSA P-384. Nothing signs or verifies with it.",
      "components": [{"role": "signature", "alg": "ML-DSA-65 with ECDSA P-384", "spec": "RFC 10073"}]
    },
    {
      "id": "0x0c05", "name": "dv-sig-slhdsa-family", "kind": "signature", "status": "reserved",
      "summary": "Holds the SLH-DSA family. A usable SLH-DSA suite gets an entry of its own that names its parameter set. Nothing signs or verifies with this one.",
      "components": [{"role": "signature", "alg": "SLH-DSA", "spec": "FIPS 205"}]
    },
    {
      "id": "0x0c06", "name": "dv-sig-fndsa-family", "kind": "signature", "status": "reserved",
      "summary": "Holds the FN-DSA family. A usable FN-DSA suite gets an entry of its own that names its parameter set. Nothing signs or verifies with this one.",
      "components": [{"role": "signature", "alg": "FN-DSA", "spec": "FIPS 206, not published"}]
    },
    {
      "id": "0x0c11", "name": "dv-passkey-es256", "kind": "passkey-signature", "status": "preferred",
      "summary": "A passkey that signs with ECDSA on P-256 and SHA-256, COSE algorithm ES256. Offered when a passkey is registered and accepted when it signs someone in, unless the passkey algorithm setting leaves it out.",
      "components": [{"role": "signature", "alg": "ECDSA P-256 with SHA-256", "spec": "RFC 9053, COSE algorithm -7; FIPS 186-5"}, {"role": "hash", "alg": "SHA-256", "spec": "W3C Web Authentication Level 3: the client data and the relying party id"}],
      "params": {"cose_name": "ES256"},
      "source": ["app/services/webauthn_service.py", "app/core/webauthn_settings.py"]
    },
    {
      "id": "0x0c12", "name": "dv-passkey-rs256", "kind": "passkey-signature", "status": "preferred",
      "summary": "A passkey that signs with RSASSA-PKCS1-v1_5 and SHA-256, COSE algorithm RS256, with a key of at least 2048 bits. Offered when a passkey is registered and accepted when it signs someone in, unless the passkey algorithm setting leaves it out.",
      "components": [{"role": "signature", "alg": "RSASSA-PKCS1-v1_5 with SHA-256", "spec": "RFC 8812, COSE algorithm -257; RFC 8017"}, {"role": "hash", "alg": "SHA-256", "spec": "W3C Web Authentication Level 3: the client data and the relying party id"}],
      "params": {"cose_name": "RS256", "rsa_min_bits": 2048},
      "source": ["app/services/webauthn_service.py", "app/core/webauthn_settings.py"]
    },
    {
      "id": "0x0c13", "name": "dv-passkey-eddsa", "kind": "passkey-signature", "status": "preferred",
      "summary": "A passkey that signs with Ed25519, COSE algorithm EdDSA. Ed448 is not accepted. Offered when a passkey is registered and accepted when it signs someone in, unless the passkey algorithm setting leaves it out.",
      "components": [{"role": "signature", "alg": "Ed25519", "spec": "RFC 9053, COSE algorithm -8; RFC 8032"}, {"role": "hash", "alg": "SHA-256", "spec": "W3C Web Authentication Level 3: the client data and the relying party id"}],
      "params": {"cose_name": "EdDSA"},
      "source": ["app/services/webauthn_service.py", "app/core/webauthn_settings.py"]
    },
    {
      "id": "0x0c21", "name": "dv-oidc-rs256", "kind": "oidc-signature", "status": "preferred",
      "summary": "A provider's ID token or logout token signed with RSASSA-PKCS1-v1_5 and SHA-256, JOSE algorithm RS256, with a key of at least 2048 bits. Accepted from every provider; no setting turns it off.",
      "components": [{"role": "signature", "alg": "RSASSA-PKCS1-v1_5 with SHA-256", "spec": "RFC 7518 section 3.3; RFC 8017"}, {"role": "hash", "alg": "SHA-256", "spec": "OpenID Connect Core 1.0: at_hash and c_hash"}],
      "params": {"jose_alg": "RS256", "rsa_min_bits": 2048},
      "source": ["app/services/oidc_client.py"]
    },
    {
      "id": "0x0c22", "name": "dv-oidc-ps256", "kind": "oidc-signature", "status": "preferred",
      "summary": "A provider's ID token or logout token signed with RSASSA-PSS, SHA-256 and MGF1 with SHA-256, JOSE algorithm PS256, with a key of at least 2048 bits. Accepted from every provider; no setting turns it off.",
      "components": [{"role": "signature", "alg": "RSASSA-PSS with SHA-256", "spec": "RFC 7518 section 3.5; RFC 8017"}, {"role": "hash", "alg": "SHA-256", "spec": "OpenID Connect Core 1.0: at_hash and c_hash"}],
      "params": {"jose_alg": "PS256", "rsa_min_bits": 2048},
      "source": ["app/services/oidc_client.py"]
    },
    {
      "id": "0x0c23", "name": "dv-oidc-es256", "kind": "oidc-signature", "status": "preferred",
      "summary": "A provider's ID token or logout token signed with ECDSA on P-256 and SHA-256, JOSE algorithm ES256. Accepted from every provider; no setting turns it off.",
      "components": [{"role": "signature", "alg": "ECDSA P-256 with SHA-256", "spec": "RFC 7518 section 3.4; FIPS 186-5"}, {"role": "hash", "alg": "SHA-256", "spec": "OpenID Connect Core 1.0: at_hash and c_hash"}],
      "params": {"jose_alg": "ES256"},
      "source": ["app/services/oidc_client.py"]
    },
    {
      "id": "0x0c31", "name": "dv-push-vapid-es256", "kind": "push-signature", "status": "preferred",
      "summary": "The vault's signature on each request to a push service (VAPID), as web push fixes it: a token signed with ECDSA on P-256 and SHA-256, JOSE algorithm ES256, with a key derived from the deployment key by HKDF-SHA256 under a label of its own. Nothing else is signed with that key.",
      "components": [{"role": "kdf", "alg": "HKDF-SHA256", "spec": "RFC 5869"}, {"role": "signature", "alg": "ECDSA P-256 with SHA-256", "spec": "RFC 8292; RFC 7518 section 3.4; FIPS 186-5"}],
      "params": {"hkdf_info": "dockvault web push vapid v1", "jose_alg": "ES256", "token_seconds": 43200},
      "source": ["app/core/web_push.py"]
    }
  ],
  "wrap_order": [
    {
      "name": "p384-v1", "post_quantum": false,
      "summary": "First-generation P-384 wraps, read and never written. A default-labelled direct wrap ranks here.",
      "suites": [
        "dv-wrap-direct-default-label",
        "dv-wrap-direct-p384-aeskw-v1",
        "dv-wrap-team-p384-aeskw-v1",
        "dv-wrap-teampriv-p384-gcm-v1"
      ]
    },
    {
      "name": "p384-v2", "post_quantum": false,
      "summary": "Version-2 wraps to a P-384 key: a DVZ2 header, ECDH, HKDF and AES-256-GCM. What this build writes.",
      "suites": [
        "dv-wrap-direct-p384-gcm-v2",
        "dv-wrap-team-p384-gcm-v2",
        "dv-wrap-teampriv-p384-gcm-v2",
        "dv-wrap-index-p384-gcm-v2",
        "dv-wrap-linktoken-p384-gcm-v2"
      ]
    },
    {
      "name": "note-p384-v4", "post_quantum": false,
      "summary": "Version-4 wraps of a note, or of a link to one, by its owner to their own P-384 key. No setting of a vault names it.",
      "suites": [
        "dv-wrap-note-p384-gcm-v4",
        "dv-wrap-notelink-p384-gcm-v4"
      ]
    },
    {
      "name": "note-copy-p384-v4", "post_quantum": false,
      "summary": "Version-4 wraps of a copy of a note to another person's P-384 key, by whoever sends it. Read, not yet written. No setting of a vault names it.",
      "suites": [
        "dv-wrap-notecopy-p384-gcm-v4"
      ]
    },
    {
      "name": "calendar-p384-v4", "post_quantum": false,
      "summary": "Version-4 wraps of what the calendar seals, each to a person's P-384 key. Read, not yet written. No setting of a vault names it.",
      "suites": [
        "dv-wrap-event-p384-gcm-v4",
        "dv-wrap-answer-p384-gcm-v4",
        "dv-wrap-book-p384-gcm-v4",
        "dv-wrap-roster-p384-gcm-v4"
      ]
    },
    {
      "name": "mlkem1024-p384-v3", "post_quantum": true,
      "summary": "Version-3 wraps to an ML-KEM-1024 and P-384 key: a DVZ2 header, then an HPKE seal. The web app's library reads and writes them; no vault is given one yet.",
      "suites": [
        "dv-wrap-direct-mlkem1024-p384-v3",
        "dv-wrap-team-mlkem1024-p384-v3",
        "dv-wrap-teampriv-mlkem1024-p384-v3",
        "dv-wrap-index-mlkem1024-p384-v3",
        "dv-wrap-linktoken-mlkem1024-p384-v3"
      ]
    },
    {
      "name": "note-mlkem1024-p384-v4", "post_quantum": true,
      "summary": "Version-4 wraps of a note, or of a link to one, by its owner to their own ML-KEM-1024 and P-384 key. The web app's library reads and writes them; no note is given one yet, and no setting of a vault names it.",
      "suites": [
        "dv-wrap-note-mlkem1024-p384-v4",
        "dv-wrap-notelink-mlkem1024-p384-v4"
      ]
    }
  ]
}
// @@ end docs/crypto-suites.json
    );

    const registry = parse(EMBEDDED);

    return Object.freeze({ SCHEMA_VERSION, STATUSES, RegistryError, parse, registry });
})();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = CryptoSuites;
}
