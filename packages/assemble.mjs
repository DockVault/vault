// What both packages' builds share: the folder npm publishes, dist/, holding the package's own manifest at the
// vault's version, its licence, its notice and what the build made. Nothing is written into the source folders.
import { readFileSync, rmSync, mkdirSync, writeFileSync, copyFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

/** The vault's version, which is the version of both packages: the VERSION file of the commit being built. */
export function vaultVersion() {
    const version = readFileSync(join(ROOT, 'VERSION'), 'utf8').trim();
    if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`VERSION holds no version: ${JSON.stringify(version)}`);
    return version;
}

/** The text with `from` replaced by `to`; it must be there exactly once, so a changed source stops the build. */
export function replaceOnce(text, from, to, where) {
    const parts = text.split(from);
    if (parts.length !== 2) {
        throw new Error(`${where}: expected once, found ${parts.length - 1} times:\n${from}`);
    }
    return parts.join(to);
}

/** A source file with LF line ends, whatever the checkout made of them: the same commit builds the same bytes. */
export function source(...path) {
    return readFileSync(join(ROOT, ...path), 'utf8').replace(/\r\n/g, '\n');
}

/**
 * Write packages/<name>/dist afresh: `files` (name to text), the manifest, LICENSE, NOTICE and README. With
 * DOCKVAULT_PACKAGES_OUT set, <that folder>/<name> instead.
 */
export function assemble(name, files) {
    const folder = join(ROOT, 'packages', name);
    const elsewhere = process.env.DOCKVAULT_PACKAGES_OUT;
    const dist = elsewhere ? join(resolve(elsewhere), name) : join(folder, 'dist');
    const manifest = JSON.parse(readFileSync(join(folder, 'package.json'), 'utf8'));
    // The manifest in the source folder is private and has no version of its own, so that folder cannot be
    // published by mistake; its paths point into dist/, which is the root of what is published.
    delete manifest.private;
    delete manifest.scripts;
    manifest.version = vaultVersion();
    const published = JSON.stringify(manifest, null, 2).replaceAll('"./dist/', '"./') + '\n';
    rmSync(dist, { recursive: true, force: true });
    mkdirSync(dist, { recursive: true });
    for (const [file, text] of Object.entries(files)) writeFileSync(join(dist, file), text);
    writeFileSync(join(dist, 'package.json'), published);
    for (const file of ['LICENSE', 'NOTICE', 'README.md']) copyFileSync(join(folder, file), join(dist, file));
    return dist;
}
