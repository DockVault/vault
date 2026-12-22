// Builds @dockvault/api: src/index.js as it is, and the types of every operation from the vault's own OpenAPI document.
//
//   node build.mjs [openapi.json]     without a file, packages/api/openapi.py makes the document first
//
// The document comes from the routes (openapi.py), so there is no second description of the API to keep in step.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ROOT, assemble, source, vaultVersion } from '../assemble.mjs';

const METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];
const key = name => (/^[A-Za-z_$][\w$]*$/.test(name) ? name : JSON.stringify(name));
const deeper = text => text.replace(/\n/g, '\n    ');
const block = members => `{\n    ${members.map(deeper).join('\n    ')}\n}`;
const known = new Set(['title', 'description', 'default', 'examples', 'example', 'deprecated', 'format', 'pattern',
    'minLength', 'maxLength', 'minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf', 'minItems',
    'maxItems', 'uniqueItems', 'propertyNames', 'contentMediaType', 'contentEncoding', 'discriminator', 'minProperties',
    'maxProperties', 'readOnly', 'writeOnly',
    '$ref', 'anyOf', 'oneOf', 'allOf', 'type', 'enum', 'const', 'items', 'prefixItems', 'properties', 'required',
    'additionalProperties']);

/** The TypeScript type of a JSON schema. A keyword this does not know stops the build rather than being left out. */
export function typeOf(schema, where = 'schema') {
    if (schema === true || schema === undefined) return 'unknown';
    if (schema === false) return 'never';
    for (const word of Object.keys(schema)) {
        if (!known.has(word)) throw new Error(`${where}: this build does not know the schema keyword ${word}`);
    }
    if (schema.$ref) {
        const name = /^#\/components\/schemas\/(.+)$/.exec(schema.$ref);
        if (!name) throw new Error(`${where}: a reference elsewhere: ${schema.$ref}`);
        return `Schemas[${JSON.stringify(name[1])}]`;
    }
    const joined = (list, by) => [...new Set(list.map((one, i) => typeOf(one, `${where}.${i}`)))].join(by);
    if (schema.anyOf || schema.oneOf) {
        const either = joined(schema.anyOf ?? schema.oneOf, ' | ');
        return /\bunknown\b/.test(either.replace(/\{[^]*\}/g, '')) ? 'unknown' : either;
    }
    if (schema.allOf?.length === 1) return typeOf(schema.allOf[0], where);
    if (schema.allOf) return `(${joined(schema.allOf, ') & (')})`;
    if ('const' in schema) return JSON.stringify(schema.const);
    if (schema.enum) return schema.enum.map(value => JSON.stringify(value)).join(' | ');
    if (Array.isArray(schema.type)) {
        return [...new Set(schema.type.map(type => typeOf({ ...schema, type }, where)))].join(' | ');
    }
    switch (schema.type) {
        case 'string': return schema.format === 'binary' || schema.contentMediaType === 'application/octet-stream'
            ? 'Blob' : 'string';
        case 'integer': case 'number': return 'number';
        case 'boolean': return 'boolean';
        case 'null': return 'null';
        case 'array':
            if (schema.prefixItems) return `[${schema.prefixItems.map(one => typeOf(one, where)).join(', ')}]`;
            return `Array<${typeOf(schema.items, `${where}[]`)}>`;
        case 'object': case undefined: {
            if (schema.type === undefined && !schema.properties) return 'unknown';
            const rest = schema.additionalProperties;
            const optional = name => ((schema.required ?? []).includes(name) ? '' : '?');
            const members = Object.entries(schema.properties ?? {}).map(([name, one]) =>
                `${key(name)}${optional(name)}: ${typeOf(one, `${where}.${name}`)};`);
            if (members.length === 0) return `{ [name: string]: ${rest ? typeOf(rest, where) : 'unknown'} }`;
            if (rest) members.push('[name: string]: unknown;');
            return block(members);
        }
        default: throw new Error(`${where}: this build does not know the type ${JSON.stringify(schema.type)}`);
    }
}

function comment(operation) {
    const first = (operation.description ?? operation.summary ?? '').trim().split(/\n\s*\n/)[0].replace(/\s+/g, ' ');
    return first ? `/** ${first.replaceAll('*/', '* /')} */\n` : '';
}

function parameters(operation, place, where) {
    // The client sends the token itself.
    const list = (operation.parameters ?? [])
        .filter(one => one.in === place && one.name.toLowerCase() !== 'authorization');
    if (list.length === 0) return null;
    const members = list.map(one =>
        `${key(one.name)}${one.required ? '' : '?'}: ${typeOf(one.schema, `${where} ${one.name}`)}`);
    return `{ ${members.join('; ')} }`;
}

function bodyOf(operation, where) {
    const body = operation.requestBody;
    if (!body) return null;
    const types = Object.entries(body.content).map(([type, content]) => {
        if (type === 'application/json') return typeOf(content.schema, `${where} body`);
        if (type === 'multipart/form-data') return 'FormData';
        if (type === 'application/x-www-form-urlencoded') return 'URLSearchParams';
        return 'Blob | ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | string';
    });
    return `body${body.required ? '' : '?'}: ${types.join(' | ')};`;
}

function answerOf(operation, where) {
    const answers = Object.entries(operation.responses).filter(([status]) => /^2/.test(status));
    if (answers.length === 0) return 'unknown';
    const types = answers.map(([status, answer]) => {
        if (status === '204') return 'null';
        const json = answer.content?.['application/json'];
        return json ? typeOf(json.schema, `${where} ${status}`) : 'unknown';
    });
    return types.includes('unknown') ? 'unknown' : [...new Set(types)].join(' | ');
}

/** The declarations of a document: its schemas and its operations. */
export function declarations(document) {
    const schemas = Object.entries(document.components?.schemas ?? {}).sort(([a], [b]) => (a < b ? -1 : 1))
        .map(([name, schema]) => `${key(name)}: ${typeOf(schema, name)};`);
    const operations = [];
    for (const [path, item] of Object.entries(document.paths).sort(([a], [b]) => (a < b ? -1 : 1))) {
        for (const method of METHODS) {
            const operation = item[method];
            if (!operation) continue;
            const name = `${method.toUpperCase()} ${path}`;
            const members = [];
            for (const [place, member] of [['path', 'path'], ['query', 'query'], ['header', 'headers']]) {
                const type = parameters(operation, place, name);
                if (type) members.push(`${member}: ${type};`);
            }
            const body = bodyOf(operation, name);
            if (body) members.push(body);
            members.push(`response: ${answerOf(operation, name)};`);
            operations.push(`${comment(operation)}${JSON.stringify(name)}: ${block(members)};`);
        }
    }
    return `/** The shapes the operations name. */\nexport interface Schemas ${block(schemas)}\n\n`
        + `export interface Operations ${block(operations)}\n`;
}

function documentOfThisVault() {
    const folder = mkdtempSync(join(tmpdir(), 'dockvault-api-'));
    try {
        const file = join(folder, 'openapi.json');
        execFileSync(process.env.PYTHON ?? (process.platform === 'win32' ? 'python' : 'python3'),
            [join(ROOT, 'packages', 'api', 'openapi.py'), file], { stdio: 'inherit' });
        return JSON.parse(readFileSync(file, 'utf8'));
    } finally {
        rmSync(folder, { recursive: true, force: true });
    }
}

const given = process.argv[2];
const document = given ? JSON.parse(readFileSync(given, 'utf8')) : documentOfThisVault();
if (document.info.version !== vaultVersion()) {
    throw new Error(`the document is of version ${document.info.version}, and VERSION says ${vaultVersion()}`);
}
assemble('api', {
    'index.js': source('packages', 'api', 'src', 'index.js'),
    'index.d.ts': `${source('packages', 'api', 'src', 'client.d.ts')}\n${declarations(document)}`,
});
