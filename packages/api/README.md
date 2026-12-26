# @dockvault/api

A small typed client of the HTTP API of a [DockVault](https://dockvault.io) vault. Its types are made from the vault's
own routes, so every operation is there with its path, query, headers and body. Only the live monitor's WebSocket,
`/ws/monitor`, is not: it is no request with an answer. It uses the platform's `fetch` and has no dependencies.

```js
import { createVaultClient } from '@dockvault/api';

const baseUrl = 'https://vault.example.com';

async function signIn() {
    const first = await createVaultClient({ baseUrl })
        .call('POST /auth/login', { body: { username, password } });
    if (first.access_token !== null) return first.access_token;
    // There is no session yet: `stage`, `methods` and `enrollment_required` say what is missing.
    if (!first.methods.includes('totp')) throw new Error('Finish this sign-in in the web app.');
    const second = await createVaultClient({ baseUrl, token: first.pre_auth_token })
        .call('POST /auth/second-factor/verify', { body: { method: 'totp', code: await askForTheCode() } });
    if (second.access_token === null) throw new Error('Finish this sign-in in the web app.');
    return second.access_token;
}

const vault = createVaultClient({ baseUrl, token: await signIn() });
const one = await vault.call('GET /vaults/{vault_id}', { path: { vault_id: vaultId } });
```

- **A sign-in may need a second step.** The vault then answers 200 with no session: `access_token` is `null`, and
  `second_factor_required` is `true`.
- `call` answers the JSON, and rejects with a `VaultApiError` (`status`, `detail`, `reason`) on a status outside 200
  to 299. An answer that says it is JSON and is not, such as one cut short, rejects with a `SyntaxError`. `raw`
  answers the `Response` unread, whatever its status: use it for downloads.
- An answer is typed where the vault's route declares its shape. Elsewhere it is `unknown`: check what you read.
- `reason` names a refusal for your program: branch on it, never on the sentence. Where it is `null`, look at `status`
  and `body`: the `/client-tasks` operations name theirs `code`.
- `call` and `raw` send an object as exactly `JSON.stringify(body)`, so a proof made over that text
  (`x-zk-key-proof`) fits the request. A string goes out as it is, as `text/plain`: give the object, not its text.
- The token goes to `baseUrl` only. A redirect is an error, never followed.
- `path` values are encoded, and one that would lead to another address (`..`) is refused.
- To send a zero-knowledge vault's data, encrypt it first: `@dockvault/crypto`.
- If your `tsconfig.json` sets `lib`, it needs `"DOM"` in it, also in an app for Node: the types name `Response` and
  `Blob`.

Some operations take a header you get from another one first. Their types name it:

- `x-second-factor`: the receipt of a step-up, for one action and one use, from `POST /auth/second-factor/step-up`.
  When it is missing the refusal is a 403, and its `detail` has `second_factor_required` and the `action` to ask for.
- `x-zk-key-proof`: the proof for a change of a zero-knowledge vault's keys. Get a challenge from
  `POST /ecc/vaults/{vault_id}/key-proof/challenge`, and make the proof with `@dockvault/crypto`.
- `x-activity-unlock`: receipts from `POST /activity/vaults/{vault_id}/unlock`, each as `<vault id>:<receipt>`, with
  commas between them.
- `x-case-unlock`: receipts from `POST /compliance/cases/{case_id}/vaults/{vault_id}/unlock`, each as
  `<vault id>=<receipt>`, with commas between them.
- `x-dv-crypto`: the newer key formats your app reads, as ids separated by single spaces (`0x0503` is the newer
  private-key envelope). Send it only for the formats your app opens: the server serves a format only to a request
  that lists it, records which apps read the envelope without it, and requires `replaces` on an envelope write
  that lists `0x0503`.
- `x-carried-file`: `1` on each piece of a file that your app copies or moves to another vault, after
  `POST /vaults/{vault_id}/files/{file_id}/carry` for it. That answer is recorded in the activity as the download, and
  the pieces read from the same address then get no row of their own. Without the first, a piece is recorded as any
  download. When the answer for a move has something in `ends_with_it`, nothing is recorded yet: ask the person, then
  send it again with `agreed` set to `true`.

`X-DV-Client` and `X-DV-Session` belong to the vault's own page, which keeps its session in a cookie. Do not send them: a
sign-in with `X-DV-Client: page` gets no token.

The version is the vault's: `0.41.0` of this package describes the API of vault 0.41.0. What may change between
versions, and which versions are supported:
[Shared packages](https://github.com/DockVault/vault/blob/main/docs/design/shared-packages.md).

Report a vulnerability as the [security policy](https://github.com/DockVault/vault/blob/main/.github/SECURITY.md) says,
not in a public issue.

Licensed under the Apache License, Version 2.0. The vault itself is licensed under AGPL-3.0.
