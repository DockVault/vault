# @dockvault/crypto

The cryptography of the [DockVault](https://dockvault.io) web app as an ES module with TypeScript types, for apps that
read and write zero-knowledge vaults: account key pairs, key wraps to people and teams, private-key envelopes and
recovery kits, file content, names, and the proofs a request carries.

It is the web app's own code, built from the same files
([`static/js`](https://github.com/DockVault/vault/tree/main/static/js)), and passes the same pinned test vectors, in
Node and in a browser. It uses the platform's WebCrypto, has no dependencies, and makes no network request. ML-KEM and
SHA-3, which WebCrypto does not have, are the parts of `@noble/post-quantum` and `@noble/hashes` the web app serves,
included in the package.

```js
import { ECCCryptoLibrary } from '@dockvault/crypto';

const crypto = new ECCCryptoLibrary();
const { privateKey, publicKey } = await crypto.generateKeypair();
const dek = await crypto.generateVaultDEK();
const context = { vaultId, recipientUserId, dekEpoch: 1 };
const wrap = await crypto.wrapVaultDEKV2(dek, publicKey, context);
const opened = await crypto.unwrapVaultDEK(wrap.wrappedDEK, wrap.ephemeralPublicKey, privateKey, context);
```

- A failure rejects with a `CryptoError`. Branch on its `code` (`CODES`), never on its message. The one other rejection
  comes from a wrap that holds a compressed point: a plain `Error` with `isTransportError`, which no retry helps.
- A code that ends in `_UNSUPPORTED` means that this version does not read the data: a newer version wrote it, or it was
  opened as something else than it is (a wrap to a team, without `teamMode`). Do not call it damaged.
- Before `decryptFileV2`, `decryptBlobV2` or `decryptStreamV2`, give the file's first bytes to `refuseNewerContent`.
  Those three report a later format as `CONTENT_INVALID`. `decryptFile` makes the check itself. A name of a later
  format gives `CONTENT_AUTH_FAILED`.
- Before you write under a vault key someone gave you, check it with `ZkKeyChecks.writeVerdict`.
- Before you encrypt a private key, for an account or for a recovery kit, ask `ZkPassphrase.problem`: `null` means the
  passphrase will do. The methods that encrypt take any passphrase, an empty one too.
- The interface is what the types name. An `ECCCryptoLibrary` has more properties than that (its settings, and members
  whose names start with `_`): do not read them and do not set them.
- It needs WebCrypto: Node 22 or later, or a browser page served over HTTPS or from this machine.
- If your `tsconfig.json` sets `lib`, it needs `"DOM"` in it, also in an app for Node: the types name `CryptoKey` and
  `Blob`.
- Build your app for ES2017 or later. Where a build turns `async` functions into generators, some failures reject with
  the platform's own error instead of a `CryptoError`.

The version is the vault's: `0.41.0` of this package is the code vault 0.41.0 serves. What may change between
versions, and which versions are supported: [Shared
packages](https://github.com/DockVault/vault/blob/main/docs/design/shared-packages.md).

Report a vulnerability as the [security policy](https://github.com/DockVault/vault/blob/main/.github/SECURITY.md) says,
not in a public issue.

Licensed under the Apache License, Version 2.0; the included parts of noble under the MIT License (`NOTICE`). The vault
itself is licensed under AGPL-3.0.
