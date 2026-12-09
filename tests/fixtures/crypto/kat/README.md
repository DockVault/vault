# Published known answers

The crypto providers check themselves against published answers when they load: the server's in
`app/core/crypto_providers/known_answers.py`, the browser's in `KNOWN_ANSWERS` of
`static/js/crypto_providers.js`. Each published set is also a file here, named
`<algorithm>-<source>.json`, and `tests/test_crypto_known_answer_files.py` holds the answers both
providers embed equal to the files' cases.

`tests/crypto_kat_vectors.py` reads the files and gives their format. In short, each file names the
suite registry component it is for (`role`, `alg`), its source (`reference`, `url`, `revision_sha256`,
`date_read`) and the SHA-256 of its canonical case list (`cases_sha256`); `manifest.json` pins the
SHA-256 of each file's bytes.

These values are public test material, not secrets, and no deployment uses them as keys.

To add a set: read it from its source, record the source, the date and, where a copy was kept, the
SHA-256 of the document; write the cases with byte strings in lowercase hex (a long one as a list of
parts); then copy the hashes the loader reports into `cases_sha256` and `manifest.json`.
