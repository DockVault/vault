# Vector generators

Each generator makes the vector files of one format with that format's test-only reference in
`tests/`. It reads the committed files, makes its cases again, and writes the two vector files and
`manifest.json` back over them, or into another folder with `--out DIR`. Every value is fixed (keys,
salts and nonces derived from names, deterministic signatures), so a second run gives the same bytes.
`tests/test_crypto_vector_generators.py` runs each into a folder of its own and compares every file
with the committed one, byte for byte.

- `gen_hybrid.py` makes `hybrid-wrap-v3/`: the team key from its 32-byte seed, the team private-key
  lists that hold that seed, the cases sealed to the team key, and every refusal that carries a wrap
  of its own, sealed to its case's key under its case's context. A case already made for its key is
  kept. The library's encapsulation takes no randomness from its caller, so a sealed refusal's KEM
  output is the ML-KEM ciphertext of its case's wrap and the point of a one-time P-384 key derived
  from the refusal's name.

      python tests/fixtures/crypto/tools/gen_hybrid.py

- `gen_envelope.py` makes `private-key-envelope-v2/`: the rewritten envelope and the passphrase change,
  from the full envelope, and the refusals for a body sealed under the earlier envelope key and for
  NaN or Infinity where a version stands.

      python tests/fixtures/crypto/tools/gen_envelope.py

- `gen_statements.py` makes `signed-statements-v1/`: every key epoch, reset, key bundle and vault suite
  statement, every signed refusal, and the wrap decisions.

      python tests/fixtures/crypto/tools/gen_statements.py

- `gen_sealed_secret.py` makes `sealed-secret-v1/` whole from fixed inputs, every case and the manifest.

      python tests/fixtures/crypto/tools/gen_sealed_secret.py

- `gen_pq_registration.py` makes `pq-registration-v1/` whole from fixed inputs: the proof of
  possession of a hybrid key and the identity proof of operation 0x07 for the same challenge, a
  direct wrap of an earlier epoch, the lineage tags over a version-3-only epoch and over one that
  keeps its version-2 wrap, and the refusals of each check. A KEM output is the ML-KEM-1024
  ciphertext of a fixed message, encapsulated by the reference as FIPS 203 does, and the point of a
  fixed one-time P-384 key. It reads only the committed wraps of `hybrid-wrap-v3/`,
  `direct-wrap-v2/` and `team-wrap-v2/` that the refusals carry.

      python tests/fixtures/crypto/tools/gen_pq_registration.py

`fixture_io.py` holds what they share: reading and writing a file in the vectors' layout and pinning
the manifest. The cases a generator does not make, it copies from the committed file. These are test
tools: the image's build context leaves `tests/` out.
