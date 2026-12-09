"""The published known answers of the crypto providers, as vector files pinned by source and hash.

The providers check themselves against published answers when they load: the server's hold theirs in
``app/core/crypto_providers/known_answers.py``, the browser's in ``KNOWN_ANSWERS`` of
``static/js/crypto_providers.js``. Each published set is also a file of ``tests/fixtures/crypto/kat/``,
named ``<algorithm>-<source>.json``, and ``tests/test_crypto_known_answer_files.py`` holds the answers
the providers embed equal to the files' cases.

A file is one JSON object:

``schema``, ``test_only``, ``notice``
    ``dockvault-crypto-kat-v1``, ``true`` and the public-test warning every crypto vector carries.
``role``, ``alg``
    The component the answers are for, as the suite registry (``docs/crypto-suites.json``) writes it.
``source``
    Where the answers were read: ``reference`` (the document and the place in it), ``url`` (or null),
    ``revision_sha256`` (the SHA-256 of the document as it was read, or null when it was not hashed)
    and ``date_read`` (``YYYY-MM-DD``).
``cases_sha256``
    The SHA-256 of the canonical case list, in lowercase hex.
``cases``
    The cases, in the source's order. Each has an ``id`` (where the source puts it) and its values,
    named in lowercase: a byte string as lowercase hex, a count or a length as a whole number. A byte
    string too long for one line may be written as a list of lowercase hex parts, read in order as one.

The canonical case list is ``cases`` with each list of parts joined into one string, written as JSON
with its keys sorted, no spaces and ASCII only (``canonical_cases``); so the layout of a value does not
change its hash. ``load_file`` and ``load_all`` return the cases in that joined form. ``manifest.json``
beside the files pins the SHA-256 of each file's bytes.

``load_all`` refuses, with a ``KatError`` that names the file and the rule: a file that is not in the
manifest, a file the manifest names that is missing, bytes that do not hash to their pin, a case list
that does not hash to its ``cases_sha256``, a field that is unknown, missing or of the wrong type, a key
given twice, and a value that is neither lowercase hex (whole or in parts) nor a whole number. Its
messages give the hash it computed, so a new set is pinned by copying them.

This module imports no DockVault code.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
KAT_DIR = ROOT / "tests" / "fixtures" / "crypto" / "kat"
MANIFEST = "manifest.json"

SCHEMA = "dockvault-crypto-kat-v1"
MANIFEST_SCHEMA = "dockvault-crypto-manifest-v1"
NOTICE = "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT"

_FIELDS = ("schema", "test_only", "notice", "role", "alg", "source", "cases_sha256", "cases")
_SOURCE_FIELDS = ("reference", "url", "revision_sha256", "date_read")
_MANIFEST_FIELDS = ("schema", "test_only", "notice", "format", "vectors")
_VECTOR_FIELDS = ("path", "sha256")

_SHA256 = re.compile(r"[0-9a-f]{64}")
_HEX = re.compile(r"(?:[0-9a-f]{2})*")
_VALUE_NAME = re.compile(r"[a-z][a-z0-9_]*")
_FILE_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\.json")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


class KatError(ValueError):
    """A known-answer file, or its manifest, breaks a rule. The message names the file and the rule."""


def _joined(value: Any) -> Any:
    if isinstance(value, list) and all(isinstance(part, str) for part in value):
        return "".join(value)
    return value


def joined_cases(cases: Any) -> Any:
    """``cases`` with each byte string written as a list of parts joined into one string."""
    if not isinstance(cases, list):
        return cases
    return [{name: _joined(value) for name, value in case.items()} if isinstance(case, dict) else case
            for case in cases]


def canonical_cases(cases: Any) -> bytes:
    """The bytes ``cases_sha256`` is the SHA-256 of."""
    return json.dumps(joined_cases(cases), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def cases_sha256(cases: Any) -> str:
    return hashlib.sha256(canonical_cases(cases)).hexdigest()


def _no_repeated_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise KatError(f"the key {json.dumps(key)} is given twice in one object")
        out[key] = value
    return out


def _no_constants(token):
    raise KatError(f"{token} is not a JSON number")


def _parse(path: Path) -> Any:
    try:
        text = path.read_bytes().decode("utf-8")
        return json.loads(text, object_pairs_hook=_no_repeated_keys, parse_constant=_no_constants)
    except KatError as exc:
        raise KatError(f"{path.name}: {exc}") from None
    except (UnicodeDecodeError, ValueError) as exc:
        raise KatError(f"{path.name}: not JSON ({exc})") from None


def _fields(obj: Any, where: str, fields) -> dict:
    if not isinstance(obj, dict):
        raise KatError(f"{where} is not an object")
    if set(obj) != set(fields):
        unknown = sorted(set(obj) - set(fields))
        missing = sorted(set(fields) - set(obj))
        raise KatError(f"{where} has the fields {sorted(obj)}: unknown {unknown}, missing {missing}")
    return obj


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise KatError(f"{where} is not a non-empty string without surrounding space")
    return value


def _is_whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_source(source: Any, where: str) -> None:
    _fields(source, where, _SOURCE_FIELDS)
    _text(source["reference"], f"{where}.reference")
    url = source["url"]
    if url is not None and not (isinstance(url, str) and url.startswith("https://") and url == url.strip()):
        raise KatError(f"{where}.url is neither null nor an https URL")
    revision = source["revision_sha256"]
    if revision is not None and not (isinstance(revision, str) and _SHA256.fullmatch(revision)):
        raise KatError(f"{where}.revision_sha256 is neither null nor a lowercase SHA-256")
    date = source["date_read"]
    if not (isinstance(date, str) and _DATE.fullmatch(date)):
        raise KatError(f"{where}.date_read is not a date written YYYY-MM-DD")
    try:
        datetime.date.fromisoformat(date)
    except ValueError:
        raise KatError(f"{where}.date_read is not a date that exists") from None


def _check_case(case: Any, where: str) -> None:
    if not isinstance(case, dict):
        raise KatError(f"{where} is not an object")
    if "id" not in case:
        raise KatError(f"{where} has no id")
    _text(case["id"], f"{where}.id")
    if len(case) < 2:
        raise KatError(f"{where} has no value")
    for name, value in case.items():
        if name == "id":
            continue
        if not _VALUE_NAME.fullmatch(name):
            raise KatError(f"{where}: the value name {json.dumps(name)} is not lowercase")
        if isinstance(value, list):
            if not value or not all(isinstance(part, str) and part and _HEX.fullmatch(part) for part in value):
                raise KatError(f"{where}.{name} is a list but not of parts in lowercase hex of whole bytes")
        elif isinstance(value, str):
            if not _HEX.fullmatch(value):
                raise KatError(f"{where}.{name} is not lowercase hex of whole bytes")
        elif not (_is_whole(value) and value >= 0):
            raise KatError(f"{where}.{name} is neither lowercase hex nor a whole number")


def check(value: Any, name: str) -> dict:
    """Check one parsed file against the rules; return it with its cases joined."""
    _fields(value, name, _FIELDS)
    if value["schema"] != SCHEMA:
        raise KatError(f"{name}: the schema is not {SCHEMA}")
    if value["test_only"] is not True or value["notice"] != NOTICE:
        raise KatError(f"{name} does not carry the public-test warning")
    _text(value["role"], f"{name}: role")
    _text(value["alg"], f"{name}: alg")
    _check_source(value["source"], f"{name}: source")
    cases = value["cases"]
    if not isinstance(cases, list) or not cases:
        raise KatError(f"{name}: cases is not a non-empty list")
    ids = set()
    for index, case in enumerate(cases):
        _check_case(case, f"{name}: case {index}")
        if case["id"] in ids:
            raise KatError(f"{name}: the case id {json.dumps(case['id'])} is given twice")
        ids.add(case["id"])
    pinned = value["cases_sha256"]
    if not (isinstance(pinned, str) and _SHA256.fullmatch(pinned)):
        raise KatError(f"{name}: cases_sha256 is not a lowercase SHA-256")
    actual = cases_sha256(cases)
    if actual != pinned:
        raise KatError(f"{name}: the case list hashes to {actual}, but cases_sha256 is {pinned}")
    return {**value, "cases": joined_cases(cases)}


def load_file(path: Path) -> dict:
    """One file, checked. ``load_all`` also checks it against the manifest."""
    return check(_parse(path), path.name)


def load_all(directory: Path = KAT_DIR) -> dict[str, dict]:
    """Every file of the directory, by file name, each checked and held to its pin in the manifest."""
    manifest = _fields(_parse(directory / MANIFEST), MANIFEST, _MANIFEST_FIELDS)
    if manifest["schema"] != MANIFEST_SCHEMA:
        raise KatError(f"{MANIFEST}: the schema is not {MANIFEST_SCHEMA}")
    if manifest["test_only"] is not True or manifest["notice"] != NOTICE:
        raise KatError(f"{MANIFEST} does not carry the public-test warning")
    _text(manifest["format"], f"{MANIFEST}: format")
    vectors = manifest["vectors"]
    if not isinstance(vectors, list) or not vectors:
        raise KatError(f"{MANIFEST}: vectors is not a non-empty list")
    pins: dict[str, str] = {}
    for index, entry in enumerate(vectors):
        where = f"{MANIFEST}: vector {index}"
        _fields(entry, where, _VECTOR_FIELDS)
        path, sha256 = entry["path"], entry["sha256"]
        if not (isinstance(path, str) and _FILE_NAME.fullmatch(path)) or path == MANIFEST:
            raise KatError(f"{where}: the path is not a file name of this directory")
        if not (isinstance(sha256, str) and _SHA256.fullmatch(sha256)):
            raise KatError(f"{where}: sha256 is not a lowercase SHA-256")
        if path in pins:
            raise KatError(f"{MANIFEST} names {path} twice")
        pins[path] = sha256
    on_disk = {p.name for p in directory.iterdir() if p.is_file() and p.suffix == ".json"} - {MANIFEST}
    missing = sorted(set(pins) - on_disk)
    if missing:
        raise KatError(f"{', '.join(missing)}: in {MANIFEST} and missing")
    unpinned = sorted(on_disk - set(pins))
    if unpinned:
        raise KatError(f"{', '.join(unpinned)}: not in {MANIFEST}")
    out = {}
    for path in sorted(pins):
        actual = hashlib.sha256((directory / path).read_bytes()).hexdigest()
        if actual != pins[path]:
            raise KatError(f"{path}: its bytes hash to {actual}, but {MANIFEST} pins {pins[path]}")
        out[path] = load_file(directory / path)
    return out
