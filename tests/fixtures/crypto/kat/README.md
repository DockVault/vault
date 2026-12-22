# Published known answers

The crypto providers check themselves against published answers when they load: the server's in
`app/core/crypto_providers/known_answers.py`, the browser's in `KNOWN_ANSWERS` of
`static/js/crypto_providers.js`. Each published set is also a file here, named
`<algorithm>-<source>.json`, and `tests/test_crypto_known_answer_files.py` holds the answers both
providers embed equal to the files' cases. `tests/test_crypto_provider_conformance.py` runs every
case of every file through every provider of the server and the browser, for every suite it serves.
Four sets are the browser's alone, since only the browser runs the version-3 wraps: the ones for
HKDF-SHA384, HMAC-SHA384, SHA-384 and MLKEM1024-P384.

`tests/crypto_kat_vectors.py` reads the files and gives their format. In short, each file names the
suite registry component it is for (`role`, `alg`), its source (`reference`, `url`, `revision_sha256`,
`date_read`) and the SHA-256 of its canonical case list (`cases_sha256`); `manifest.json` pins the
SHA-256 of each file's bytes.

These values are public test material, not secrets, and no deployment uses them as keys.

To add a set: read it from its source, record the source, the date and, where a copy was kept, the
SHA-256 of the document; write the cases with byte strings in lowercase hex (a long one as a list of
parts); then copy the hashes the loader reports into `cases_sha256` and `manifest.json`. A file for an
algorithm the conformance test cannot yet run fails there until it can; a suite the new file gives its
vector to comes off that test's owed list.
