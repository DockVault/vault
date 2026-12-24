# Post-quantum key routes: the wire contract

`pq-key-routes-v1.json` is the one description of what the vault's page and its server say to each other for
post-quantum keys: hybrid key registration and its possession check, account statements, post-quantum wrap
writes, the version-3 share, the `X-DV-Crypto` header, the link token wraps, and the server side of the new
envelope and recovery kit. Version 1.2.0 is settled: the server and the page are built against it at the same
time, and both test suites read it. In the vault repository it lives at `docs/pq-key-routes-v1.json`, beside
`docs/crypto-suites.json`, and this text at `docs/pq-key-routes-v1.md`. The design documents it follows are
`docs/design/vault-zk-hybrid-wrap-v3.md`, `docs/design/vault-zk-key-proof-v1.md`,
`docs/design/vault-private-key-envelope-v2.md` and `docs/design/vault-pq-rewrap.md`; where this file and a
design differ, the design is right and this file is changed.

## What the file holds

- `version` and `status`.
- `conventions`: encodings (base64, UUID, hex, PEM, times), `required` and `nullable`, the bounds, the refusal
  body, the words a detail must avoid, what each page action means (`actions`), how often and when the page
  retries by itself (`retries`), what a page does with a reason it does not know (`unknown_reason`), how the
  two 503 answers are told apart (`service_unavailable`), how a signed body is checked (`signed_body_check`),
  the order in which rows are locked (`lock_order`), how the loss answers count files (`loss_counts`), the
  field the administrators' status page shows (`status_page`), the reference's answers that are not refusals
  (`success_answers`), the answers of a vault's retirement, whose route
  this version does not describe yet (`retirement_answers`), which envelope is an account's first of the new
  format (`first_envelope`), the codes of 1.0.0 no server gives and what took their place
  (`withdrawn_codes`), the word for "this server makes no new keys now" (`no_new_keys`), the server tests
  that land with the first routes (`tests_with_the_first_routes`), which rows a given-up key keeps
  (`kept_rows`), which other holders a loss answer counts (`loss_other_holder`), the warning the removal,
  leaving, switching off and deletion routes give in place of a refusal (`removal_warning`), the one form of
  the vaults lost that the loss answers give and the body of `0x0A` sends back (`lost_vaults`), how long that
  body may grow and what the page says when a loss does not fit (`lost_vaults_size`), and how the examples are
  read (`examples`).
- `headers[]`: each header, its grammar (a `regex` where one applies) and its rules.
- `signed_bodies[]`: for operations `0x07`, `0x08`, `0x09` and `0x0A`, the routes that carry the body, the
  challenge operation it is issued under, which values go into the transcript and which travel in the HTTP
  body. Byte layouts stay in the key-proof design; this file names its sections. `0x0A` also gives the order
  of its checks (`check_order`).
- `routes[]`: every new and changed route, and two pinned ones. `change` is `new`, `changed` or `pinned`
  (unchanged, but a test holds it). Each gives the callers, the rate bucket (null when the route has none), the
  request (headers, path, query, and body fields with type, encoding, length, allowed `values` and whether
  required), the success answer, what an older server answers and what the page does then, and `refusals`:
  every code the route may answer. A body with several shapes lists them under `forms`.
- `refusals[]`: one table for every route. Each entry has `code`, HTTP `status`, `wire_reason` (the `reason`
  member of the body, or null when the body has none), the exact `detail` (alternatives are separated by
  ` | `), `answers` (the answer strings of the registration reference, `tests/pq_registration_reference.py`,
  that it stands for), `existing` (true when the server before this contract already gives it) and exactly
  one `action`. Every code is used by at least one route.
- `examples[]`: requests a correct server accepts and the answers it gives. `given` describes the state the
  request is made in; `code` names the refusal of a refusal example; `make` lists the values a test computes
  at run time (challenge ids, MACs, hashes of stored bytes); `omits` names a header left out on purpose; a
  `query` member gives a request's query. Every other value is valid as written: public keys are real keys, and
  wraps have a correct header and length. Bodies, headers and envelopes marked as taken from a reference vector
  are the bytes of `tests/fixtures/crypto/pq-registration-v1/`. No value is a secret.

## How the server's tests read it

- For every route: each code in `refusals` exists in `refusals[]`; a request built to cause it gets that
  status and, when `wire_reason` is not null, that `reason`. For a code that is not `existing`, the `detail`
  matches exactly; for an `existing` one it is one of the sentences given.
- No route answers a code it does not list: a test drives each failure path of the route and looks the
  answer up in the route's list.
- For every answer string of the reference implementation: the server's refusal carries the code whose
  `answers` list holds it. Collapsed sets (for example the possession check's not-found, not-yours,
  other-component, not-pending and used) give byte-identical bodies.
- Field bounds: a value one byte or character over `bytes`, `chars`, `max_bytes` or `max_chars` is refused;
  a value outside `values` is refused; `vault-wrap-write` takes 4 MiB and 1,024 rows, and one byte or one
  row more is refused.
- Signed bodies: every case listed in `conventions.signed_body_check` gives `zk-key-proof-malformed`, and the
  challenge is still usable afterwards.
- Temporary credentials: every route whose callers say so refuses them before the rate budget is charged.
- Each example's request, replayed against a fixture in the state `given` describes, with the values in
  `make` computed, gets the example's status and body. Values in `make` are compared by form, not value.
- The lock order of `conventions.lock_order` is tested with forced PostgreSQL interleavings: two retirements
  of the last two holders of a vault, a retirement against a version-3 share, a retirement against a
  restore from an older kit, and each of these against the deletion of an account.
- The two 503s: busy carries `reason` `busy` and Retry-After; crypto-unavailable carries `reason`
  `crypto-unavailable` and an `error_id`, and no Retry-After. A missing post-quantum provider on the loss
  routes and on an envelope write that retires a key answers crypto-unavailable, never busy.

## How the page's tests read it

- For every code: the page takes the `action` and no other. `retry` follows `when` (`at-once`, `after-fetch`,
  `after-reload`, `after-wait` with Retry-After) within `conventions.retries`; `ask-person` asks what `ask`
  says; `stop` shows what `show` says. The page never reloads by itself. It branches on `reason`, never on
  `detail`, except for the refusals with no `wire_reason`, where it uses the status and the sentence.
- A 503 follows `conventions.service_unavailable`, a 503 with no reason included.
- For every changed route: the page works with the `older_server` answer, and with a new server's answer.
- Signed bodies: the page serializes each body once, in the stated key order, and sends those bytes; a test
  checks that the bytes sent hash to the value the proof covers.
- The examples serve as fixtures for a fake server: each request the page makes in a flow must match one,
  field for field, with the `make` values left free.
- The set-up order in the notes of `hybrid-key-register` is tested by breaking the flow after each request,
  in one tab and in two, and checking that the person can still unlock and open everything.
- A list of the person's own keys that names a retired key is refused by the page; the example of a list after
  a retirement, which names only the new key, passes.

## Tests that read it

- `tests/test_pq_key_routes_contract.py` reads this file and the tree only: every code a route uses exists,
  none is unused, each has one action of a known kind, no detail uses a word of `conventions.detail_words`,
  each example fits its route, the signed bodies of the examples are compact and in order, the body of
  `0x0A` has the keys of the reference's `envelope_retire_body` in their order, an example taken from a
  reference vector carries that vector's body and proof header byte for byte, the vaults lost of the loss
  answers and of the body of `0x0A` have the same fields, every answer of the
  reference for these routes stands for a code here and every code's `answers` are answers of the
  reference, the two 503s are told apart by `wire_reason`, the own-keys list has only `pending-pop` and
  `active`, no withdrawn code is defined or used, the envelope wait's states carry the word for "no new
  keys now", the removal warning is an optional field that no refusal carries, and a registration is refused
  with `waiting-exists` while another waiting key exists and never removes one.
- The step that builds the routes adds the tests that need the server: each route's failure paths against
  its list, the examples replayed against a fixture, the field bounds, the two 503 answers of the shared
  handlers, the lock order on PostgreSQL, and the route tests the notes name (an envelope write without
  `replaces` over a new-format envelope, a write that leaves out the key in use, a list after a retirement,
  the loss counts and their limits). The tests of `conventions.tests_with_the_first_routes` land in the same
  commit as the first route.

## When to change the version

`version` is MAJOR.MINOR.PATCH. These rules hold from the first release that ships this file; until then a
change is made in place, and the change log says which changes these rules would call major.

- **Major**: a route's method or path changes; a field is removed, renamed, retyped or newly required; a
  bound shrinks; a code's status, `wire_reason` or `action` kind changes; a signed body's key order or form
  changes; the header grammar changes; the lock order changes. Both sides must change together.
- **Minor**: a new route, a new optional field, a new form of a body, a new value of a field the page only
  displays, a new refusal code, a new header id, a bound that grows. An older page or server still works.
- **Patch**: wording of `detail`, `notes`, `show`, `ask` or `what` only, with no change to any code, status
  or action kind; a new example. A changed `detail` still needs the server's sentence changed in the same
  commit.

Settling an open question that changes the file is a minor or a major change by these rules.

## Changes

- **1.2.0.** `lost_vaults` in the body of `0x0A` was a list of vault ids. It is now a list of objects, each a
  vault's id and the epochs or generations of it that are lost, in one order (`conventions.lost_vaults`), and
  the server compares them as sets of vault, kind and number; a list of ids is malformed. By the rules above
  this is a major change (a signed body's form changes). The loss answers (`key-loss`, `key-loss-restore`)
  name each vault's `epochs` or `generations` beside `whole` and `files`, a new field the page sends back:
  minor. `conventions.lost_vaults_size` says how long the body may grow and what the page says when a loss
  does not fit: no code is added. A registration never retires or removes anything: while the person has
  another waiting key of the type, `hybrid-key-register` answers 409 `waiting-exists` and writes nothing, a
  check after `active-exists` and before `generation-not-next` (the same key sent again stays 201, created
  false); the route's notes give the whole order of its checks. A waiting key goes only by name in an envelope
  write with the identity key proof (`0x0A`, `gives_up` null), by the 30-day clean-up, which retires it, or
  with the account; a proof of possession answered `active-exists` retires the key it was sent for, since the
  proof carries the identity key. A new refusal code: minor. The notes now also say: that the setting and
  the wait are asked of a first key only, with every `CRYPTO_REWRAP` value but `on-unlock` counting as off
  (`admin-run` included); that a waiting key retired and sent again answers `key-retired` (with an example);
  the audit action of a registration (`zk_keypair_registered`); that a proof of possession under
  `CRYPTO_REWRAP` off stays allowed; and that a `user_id` that is not a uuid gets an empty list from
  `hybrid-keys-of-person`. The possession check's note that an activation leaves no other waiting key
  is gone (a person has one at most), and `active-exists` says the possession check retires its own key.
  `replaces` is asked only where an envelope is stored. The wait's clients no longer carry `signed_out`, which
  nothing wrote; a client's record goes once its last fetch is over 30 days old.
  In the body of `0x0A`, `replaces` is the stored envelope's hash or null, written out, and null only while
  nothing is stored; null while an envelope is stored, or a hash while none is, is `envelope-changed`.
  `key-loss-restore` answers a loss longer than the room the write's body leaves for `lost_vaults`
  (`conventions.lost_vaults_size`) with `too_long` true and no `vaults` field at all (never an empty list), and
  is `busy` while two loss reads run over the whole deployment. A write that gives up a key asks the loss once
  before its locks, taking one of those two places (`busy` before anything is written), and again under them
  without one. `kept-rows-own` answers a `vault_id` that is not a uuid with `request-invalid`.
  Before the first release, so the changes are made in place.
