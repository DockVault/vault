# @dockvault/api

A small typed client of the HTTP API of a [DockVault](https://dockvault.io) vault. Its types are made from the vault's
own routes, so every operation is there with its path, query, headers and body. It uses the platform's `fetch` and has
no dependencies.

```js
import { createVaultClient } from '@dockvault/api';

let token = null;
const vault = createVaultClient({ baseUrl: 'https://vault.example.com', token: () => token });

const signedIn = await vault.call('POST /auth/login', { body: { username, password } });
token = signedIn.access_token;
const one = await vault.call('GET /vaults/{vault_id}', { path: { vault_id: id } });
```

- `call` answers the JSON, and rejects with a `VaultApiError` (`status`, `detail`, `reason`) on a status outside 200
  to 299. An answer that says it is JSON and is not, such as one cut short, rejects with a `SyntaxError`. `raw`
  answers the `Response` unread, whatever its status: use it for downloads.
- An answer is typed where the vault's route declares its shape. Elsewhere it is `unknown`: check what you read.
- The token goes to `baseUrl` only. A redirect is an error, never followed.
- `path` values are encoded, and one that would lead to another address (`..`) is refused.
- To send a zero-knowledge vault's data, encrypt it first: `@dockvault/crypto`.

The version is the vault's: `0.41.0` of this package describes the API of vault 0.41.0. What may change between
versions, and which versions are supported:
[Shared packages](https://github.com/DockVault/vault/blob/main/docs/design/shared-packages.md).

Licensed under the Apache License, Version 2.0. The vault itself is licensed under AGPL-3.0.
