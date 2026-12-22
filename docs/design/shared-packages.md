# Shared packages for apps

The vault publishes two npm packages, so that a desktop or mobile app does not carry a copy of its code:

| Package | Contents | Built from |
| --- | --- | --- |
| `@dockvault/crypto` | The web app's cryptography: key suites and providers, account keys, key wraps, private-key envelopes, recovery kits, file content, names, key proofs, the checks a member makes before writing, and the rule for a new passphrase | `static/js/crypto_suites.js`, `crypto_providers.js`, `ecc_crypto.js`, `zk_key_checks.js`, `zk_passphrase.js` |
| `@dockvault/api` | A small client of the vault's HTTP API, and the types of every operation | `packages/api/src`, and the app's own routes |

Both are ES modules with TypeScript types, and have no dependencies.

## One copy of the code

`static/js` stays the only copy of the cryptography. `packages/crypto/build.mjs` takes the five files word for word into
one module. It replaces only what makes them classic scripts, that is how each finds the one before it and its CommonJS
export, each exactly once: a file that starts to load in another way stops the build. The web app is served as before.
Nothing under `static/` changes for the packages, so its integrity hashes and the signed list of web files are not
affected, and `packages/` does not enter the image.

The package differs from the page in one behaviour. The web app has its server decompress a compressed P-384 point,
with the session's token. The package has no server and makes no network request, so it refuses such a wrap. No
version of the vault writes one.

The API's types are not kept in the repository. `packages/api/openapi.py` loads the app and writes the OpenAPI
document of its routes, and `packages/api/build.mjs` makes the types from it at each build. A schema keyword the build
does not know stops it. Where a route declares no shape for its answer, the type is `unknown`. A route that reads its
body itself declares it for the document (`openapi_extra`); a test finds one that does not.

`packages/<name>/dist` holds what is published. The source folder's `package.json` is private, so npm refuses to publish
the folder by mistake.

    npm ci --ignore-scripts
    npm run build          # needs Python with requirements.lock installed (PYTHON names another interpreter)
    npm run typecheck
    python packages/run_vectors.py packages/crypto/dist/index.js

## What holds them to the vault

- `packages/run_vectors.py` runs the vault's own crypto tests, the pinned vectors among them, with the built package in
  the place of the served scripts, and fails if one of the five was never loaded from the package. One test is left out,
  with its reason in the file: it is about the server's decompression.
- `tests/test_ui_shared_packages.py` imports the built module in Chromium and reads the pinned vectors of every format.
- `tests/test_shared_packages.py` compares the package with the served files line by line, the types with the module's
  members, and the operations with the app's routes.
- `packages/types.check.mts` is compiled, never run: uses that must compile, and uses that must not. This needs
  TypeScript, so it runs with `npm run typecheck` and in the release workflow's `packages` job, not in the vault's own
  test lanes.

## Versions

A package has the version of the vault it was built from, and is published with it. There is no release of a package
alone. A release of a maintenance line publishes its packages under the npm tag `release-X.Y`, so `latest` stays with
the highest version, as the image's tag does.

Until 1.0 a new minor version (0.41 to 0.42) may change either package's interface, and a patch version (0.41.0 to
0.41.1) does not. An app should pin the exact version, or `~0.41.0`, and never a range that admits the next minor.

### What counts as a breaking change

- `@dockvault/crypto`: an exported name, or a public member, that is removed or changes what it takes or answers; an
  error code that changes its meaning; a format that is no longer read. A member whose name starts with `_` is not
  part of the interface. A new export, a new optional argument and a new error code are not breaking, so an app must
  handle a code it does not know.
- `@dockvault/api`: `createVaultClient`, `call`, `raw` or `VaultApiError` changing. The operations are the vault's:
  one that is removed or takes something else is a change of the API, and appears in the types of the version that
  made it.

Every breaking change is named in the release notes of its version, with what an app does instead.

### Formats

Reading comes before writing. A version that writes a new format is preceded by one that reads it, and every format a
released vault has written stays readable. A package never misreads a later format: a key envelope, a recovery kit, a
wrap and `decryptFile` refuse it with a code that ends in `_UNSUPPORTED`. The three readers of version-2 content leave
that to `refuseNewerContent`, which an app calls first, as the web app does, and a name of a later format fails as
`CONTENT_AUTH_FAILED`. So an app keeps `@dockvault/crypto` at the version of the newest vault it opens, or later. An
app that writes to an older vault writes what that vault's own web app would have written.

## Support for apps

The packages follow the vault's [supported versions](../../.github/SECURITY.md): until 1.0 only the newest release
gets fixes, and a security fix in a package is a new release of the vault and of both packages. An app may talk to a
vault older or newer than its package. It should read the vault's version, treat a 404 or a 405 for an operation as
"this vault does not have it", and offer the update when it meets an `_UNSUPPORTED` code. An app built on these
packages is responsible for shipping their security fixes to its users.

## Licence

The vault is licensed under AGPL-3.0. The two packages are published under the Apache License 2.0, so that an app of any
licence can use them. The same files in the vault stay under AGPL-3.0.

This needs the agreement of everybody who wrote a part of the files the packages are built from:

- the five scripts above, and `docs/crypto-suites.json`, whose text `crypto_suites.js` holds;
- `packages/`;
- `app/api`, `app/routers` and `app/core/models.py`: the names, texts and shapes of the routes become the types of
  `@dockvault/api`.

Before a version is published, each person with a change in one of these files must have signed a contributor agreement
that covers them and lets DockVault license that work under Apache-2.0.

`packages/authors.mjs` holds the list of those people, by the address of their commits. `npm run build` runs it first,
and stops when a commit after version 0.40.0 changed one of these files and its author, or a co-author it names, is not
on the list. It says which commit, and what to do. The authors up to 0.40.0 were looked through by hand. It needs the
whole history, follows a renamed file, and cannot see work that was pasted in from somewhere else. A commit's author is
what its writer put there, so it is a reminder and not a proof.

It holds back only the packages. It is not one of the vault's own tests, and a change to the vault waits for no
agreement. To build the packages for yourself without it: `npm run build --workspaces`.

## Publishing

The release workflow, `.github/workflows/release.yml`, does it, in two jobs that nothing of the vault's own release
waits for. The repository variable `NPM_PACKAGES` switches them:

| `NPM_PACKAGES` | What a release does |
| --- | --- |
| not set, or any other value | nothing: the state it ships in |
| `build` | `packages` builds and tests both and keeps the two tarballs as the run's artifact `npm-packages` |
| `publish` | the same, then `publish-packages` stages both at npm, once the vault's own release is out |

`publish-packages` runs on GitHub's own runner and holds no npm token. npm trusts the workflow (trusted publishing over
OpenID Connect), records from which commit and run each package was built (provenance), and lets it only stage. A staged
version is not public until a maintainer approves it at npm with their second factor.

It publishes the tarballs that `packages` tested, and builds nothing. npm accepts a version once, so when one of the two
fails, `gh run rerun <run id> --failed` runs that one again.

### Switching it on

npm lets a trusted publisher be set only for a package that exists, so the first version is published by hand:

1. Set the repository variable `NPM_PACKAGES` to `build` and make a release. A practice run builds them too, but only to
   look at: npm keeps a version for good, and a practice run's is not of the released commit.
2. Download the artifact `npm-packages` from the release's own run (the one its tag started), and publish each file
   signed in as an owner of the npm organisation `dockvault`, with the second factor:
   `npm publish dockvault-crypto-X.Y.Z.tgz` and `npm publish dockvault-api-X.Y.Z.tgz`. These two have no provenance.
3. At npm, in the settings of each package, add a trusted publisher: GitHub Actions, organisation `DockVault`,
   repository `vault`, workflow file `release.yml`, no environment, and allow only `npm stage publish`.
4. In the same settings, under Publishing access, choose "Require two-factor authentication and disallow tokens".
5. Set `NPM_PACKAGES` to `publish`. npm drops a trusted publisher that has published nothing two days after it was
   set, so do steps 3 and 5 just before a release.
6. After each release, approve the two staged versions at npm (Staged Packages), or with `npm stage approve <id>`.

The workflow's file name is part of what npm trusts: `release.yml` starts the run and holds the job. If the job ever
moves to a reusable workflow, npm still checks the name of the workflow that calls it, and both
need `id-token: write`.
