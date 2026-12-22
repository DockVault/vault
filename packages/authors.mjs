// Stops the build of both packages when somebody has written a part of them who is not on the list below.
//
//   node packages/authors.mjs     (npm run build does it first)
//
// The vault is licensed under AGPL-3.0 and the packages under Apache-2.0, so everybody whose work is in them must have
// agreed to that licence (docs/design/shared-packages.md, "Licence"). The history says who that is: the author of each
// commit, and the co-authors it names. A commit's author is what its writer put there, so this reminds, it does not
// prove. It is no part of the vault's own tests: only the packages wait for an agreement, never a change to the vault.
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * The commit addresses of the people whose work the packages may hold. Add one only when that person's signed
 * contributor agreement covers the files below, and use the address their commits show, best GitHub's noreply one.
 */
const AGREED = ['67831730+ApostolisC@users.noreply.github.com'];

/**
 * The commit up to which the authors were looked through by hand: version 0.40.0, all of it the work of the first
 * person on the list. Move it only after looking through what lies between, such as when a change was taken out again.
 */
const LOOKED_THROUGH = 'b07b127476101ef72bdd4fefc12d211b49bfecc4';

/** What the packages are made from. The routes' names, texts and shapes become the types of @dockvault/api. */
export const PACKAGED = [
    'packages/',
    'static/js/crypto_suites.js',
    'static/js/crypto_providers.js',
    'static/js/ecc_crypto.js',
    'static/js/zk_key_checks.js',
    'static/js/zk_passphrase.js',
    'static/js/vendor/noble/noble-pq.js',
    'docs/crypto-suites.json',
    'app/api/',
    'app/routers/',
    'app/core/models.py',
];

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function git(...args) {
    return execFileSync('git', ['--no-replace-objects', '-C', ROOT, '-c', 'core.quotePath=false',
        '-c', 'log.showRoot=true', '-c', 'log.showSignature=false', ...args],
    { encoding: 'utf8', maxBuffer: 1 << 30, stdio: ['ignore', 'pipe', 'pipe'] });
}

function holds(commit) {
    try {
        git('merge-base', '--is-ancestor', commit, 'HEAD');
        return true;
    } catch {
        return false;
    }
}

/** The commits after LOOKED_THROUGH: each one's id, its authors' addresses and its files. */
function commits() {
    const listed = git('log', '-c', '-M', '-l10000', '--name-status',
        '--format=%x02%H%x01%ae%x01%(trailers:key=Co-authored-by,valueonly,separator=%x01)%x03',
        `${LOOKED_THROUGH}..HEAD`);
    return listed.split('\x02').slice(1).map(text => {
        const [head, files] = text.split('\x03');
        const [id, author, ...others] = head.split('\x01');
        const named = others.filter(Boolean).map(other => /<([^<>]*)>\s*$/.exec(other)?.[1] ?? other);
        return {
            id,
            authors: [author, ...named].map(one => one.trim()),
            // A line is a status and a path, or for a renamed file its old path and its new one.
            files: files.split('\n').filter(Boolean)
                .map(line => line.split('\t').slice(1).map(path => path.replace(/^"|"$/g, ''))),
        };
    });
}

function strangers() {
    const history = commits();
    const paths = new Set(PACKAGED);
    const packaged = path => paths.has(path)
        || [...paths].some(folder => folder.endsWith('/') && path.startsWith(folder));
    // A file that was renamed into the packages brings what was written to it under its old name.
    for (let before = -1; before !== paths.size;) {
        before = paths.size;
        for (const { files } of history) {
            for (const [from, to] of files) if (to !== undefined && packaged(to) && !packaged(from)) paths.add(from);
        }
    }
    const agreed = new Set(AGREED.map(one => one.toLowerCase()));
    return history.flatMap(({ id, authors, files }) => {
        const touched = files.map(names => names.at(-1)).filter(packaged);
        const others = touched.length ? authors.filter(one => !agreed.has(one.toLowerCase())) : [];
        return others.map(one => `  ${id.slice(0, 12)}  ${one}  ${touched[0]}`
            + (touched.length > 1 ? ` and ${touched.length - 1} more` : ''));
    });
}

function refusal() {
    let whole;
    try {
        whole = git('rev-parse', '--is-shallow-repository').trim() === 'false';
    } catch {
        return 'This folder is not a git checkout, so nothing says who wrote the files the packages are made from.';
    }
    if (!whole) {
        return 'This checkout holds only the last part of the history, so it cannot say who wrote the files the\n'
            + 'packages are made from. Fetch the rest (git fetch --unshallow; in a workflow, fetch-depth: 0) and\n'
            + 'build again.';
    }
    if (!holds(LOOKED_THROUGH)) {
        return `This branch does not come from ${LOOKED_THROUGH.slice(0, 12)}, up to which the authors were looked\n`
            + 'through.';
    }
    const found = strangers();
    return found.length === 0 ? null : [
        'Somebody whose agreement is not on record here wrote a part of what the packages are made from:', '',
        ...found, '',
        'The packages are published under Apache-2.0 and the vault is not, so that person has to agree first.',
        'Do one of these, then build again:',
        '  - have them sign the contributor agreement, covering these files, and add the address of their commits to',
        '    AGREED in packages/authors.mjs;',
        '  - or take their change out of these files, and move LOOKED_THROUGH in the same file to the commit that did.',
        'The vault itself is not held back: only the packages are not built and not published.',
    ].join('\n');
}

const refused = refusal();
if (refused) {
    console.error(`${refused}\n\nTo build them for yourself only, without this check: npm run build --workspaces`);
    process.exitCode = 1;
}
