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
  kept, and so are the back-fill cases of an older team generation and their refusals. The library's
  encapsulation takes no randomness from its caller, so a sealed refusal's KEM output is the ML-KEM
  ciphertext of its case's wrap and the point of a one-time P-384 key derived from the refusal's name.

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
  keeps its version-2 wrap, the lineage tag of a version-3-only rotation into a new team generation,
  the identity proofs of operations 0x08 (account statements) and 0x09 (wrap writes: the
  generation back-fill with both team components, a re-grant, and the earlier-files grant of a
  direct vault with its later re-grant), and the refusals of each check, with the store and count
  decisions of the generation back-fill. Its later cases are a failure report, a report once no
  version-2 value of the team key is left, a name-index row and its report, a link token's wrap and
  its report, and a team private-key row written with its generation's components; its later
  refusals hold which stored rows count as verified, whether a generation's components are
  confirmed, retirement's check of the rows, and the body of operation 0x07. A KEM
  output is the ML-KEM-1024 ciphertext of a fixed message, encapsulated by the reference as FIPS 203
  does, and the point of a fixed one-time P-384 key. It reads only the committed wraps and keys of
  `hybrid-wrap-v3/`, `direct-wrap-v2/` and `team-wrap-v2/` that the cases and refusals carry.

      python tests/fixtures/crypto/tools/gen_pq_registration.py

- `gen_fingerprint.py` makes `fingerprint-sha384-v1/` whole from the committed keys of
  `pq-registration-v1/`: the component fingerprint of each hybrid key and of the person's P-384
  identity key, the person fingerprint over the two, its shown form, and the refusals.

      python tests/fixtures/crypto/tools/gen_fingerprint.py

- `gen_call.py` makes `call-v1/`: the keys, the check and the frames of a call. The outputs of the hybrid
  KEM are read from the committed file; `tests/test_call_vectors.py` makes them again from their randomness.

      python tests/fixtures/crypto/tools/gen_call.py

- `gen_note.py` makes `note-v1/` whole from fixed inputs: notes and links encrypted in the browser with
  every value between the text and the stored bytes, in the P-384 and the hybrid suite, and every
  refusal, each as the inputs that differ from its case's. A KEM output is made as for
  `pq-registration-v1/`. The one committed value it reads is a version-2 wrap of `direct-wrap-v2/`,
  which a refusal carries.

      python tests/fixtures/crypto/tools/gen_note.py

- `gen_note_copy.py` makes `note-copy-v1/` whole from the keys of `gen_note.py`: the wrap of a note's
  copy from one person to another, with every value on the way, and what its reader refuses.

      python tests/fixtures/crypto/tools/gen_note_copy.py

- `gen_calendar.py` makes `calendar-v1/` whole from fixed inputs with `tests/calendar_reference.py`: the blocks of
  the calendar's four texts at every edge of a size, the blocks a reader refuses and what it calls each, one sealed
  text of each kind, and the wraps of their keys with their refusals. `calendar_corners.py` beside it holds the plans
  of an event and the wraps at the corners of the format, which it puts among them.

      python tests/fixtures/crypto/tools/gen_calendar.py

`fixture_io.py` holds what they share: reading and writing a file in the vectors' layout and pinning
the manifest. The cases a generator does not make, it copies from the committed file. These are test
tools: the image's build context leaves `tests/` out.
