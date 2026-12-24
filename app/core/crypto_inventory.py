"""The crypto inventory: how many stored keys of each suite and kind there are, and the providers in use.

It reads every store of ``app/core/crypto_stores.py`` and counts what each holds by the registry suite that
wrote it (``docs/crypto-suites.json``), then adds the crypto providers: their libraries and versions, whether
they passed their self-tests, and any provider dropped because it failed one. The host tool asks for it
(``python -m app.core.host_operator crypto-inventory``; ``dockvault.py crypto inventory``, ``--json``).

**What it reads, and how.** A store that names its suite by a label column is counted by a GROUP BY on that
column. A store whose label is a member of a JSON column, or whose suite is in a JSON value (the team-key object, a
private-key envelope), is read in bounded batches. A store whose suite is in its value's own header is counted
by a GROUP BY on the value's first characters, so the rest of the value is never read. Every statement runs
under a statement timeout on PostgreSQL, and the whole read within ``SECONDS``. It writes nothing.

**What it says.** Counts, and the names of suites, kinds, tables, columns, providers and libraries: never a
value, a label read from a row, or anyone's identifier. A value whose suite this registry does not know, or
does not give the store's kind, is counted as ``unknown``, never left out. Every suite of a store's kinds is
listed, with 0 when nothing holds it, so a suite added to the registry file is counted with no change here.

**The profile.** From the counts, per kind and over all of them, whether the crypto profile in force
(``CRYPTO_PROFILE``) accepts the suites in use, judged by each suite's registry components (``CNSA`` says where
each algorithm stands). A suite it does not accept is named with its count; a suite it cannot judge, or any value
counted as unknown, makes the verdict "cannot tell", never "meets". It states where each algorithm in use stands,
use by use, and never that the product as a whole meets a standard (``LIMITS``).

The classification and the answer are pure (the standard library and the registry reader); the database and
the providers are imported only where they are read.
"""

from __future__ import annotations

import base64
import binascii
import functools
import json
import os
from typing import Iterable, Optional, Tuple

from app.core import crypto_stores, crypto_suites

# The answer's shape. A change that removes or renames a member, or changes what one means, raises it.
SCHEMA_VERSION = 1

# What a value counts as when no suite of its store's kinds is known to hold it.
UNKNOWN = "unknown"

# A version-2 value opens with this magic, then its version byte and its purpose byte
# (docs/design/vault-zk-envelope-v2.md, section 6.1).
V2_MAGIC = b"DVZ2"
HEADER_BYTES = 6
# The base64 characters read for a header: 12 characters are 9 bytes, the header and some more.
HEADER_CHARS = 12

# The rows read at once from a store read in batches.
BATCH = 500
# How long the whole read may take, in seconds, and one statement of it on PostgreSQL, in milliseconds.
SECONDS = 60.0
STATEMENT_MS = 15000

# A Standard vault with no seal method recorded is read as sealed under its password when it has one, else under
# the master key (app/core/vault_key_utils.py): the store's table, and the label each case reads as.
UNLABELLED_SEAL = {"vaults": ("password", "master_key")}

READ_FAILED = ("The database could not be read, so no counts are given; the providers stand. The container's "
               "standard error says why.")
READ_LATE = "The database did not answer within {seconds:g} seconds, so no counts are given; the providers stand."


def _registry(registry):
    return registry if registry is not None else crypto_suites.REGISTRY


def _name_if_held(suite, store) -> str:
    return suite.name if suite is not None and suite.kind in store.kinds else UNKNOWN


# --------------------------------------------------------------------------- one value to its suite

def suite_of_label(store, label, registry=None) -> str:
    """The suite a label store's label names, or UNKNOWN (no label, a label this registry does not know, or one of
    a kind the store does not hold)."""
    return _name_if_held(_registry(registry).by_label(label), store)


def suite_of_id(store, suite_id, registry=None) -> str:
    """The suite a suite-id store's id names, or UNKNOWN (no id, an id this registry does not know, or of a suite
    the store does not hold: crypto_stores.id_store_holds). The id is the integer of the registry's hexadecimal
    id."""
    try:
        number = int(suite_id)
    except (TypeError, ValueError):
        return UNKNOWN
    if not 0 <= number <= 0xFFFF:
        return UNKNOWN
    try:
        suite = _registry(registry).by_id("0x%04x" % number)
    except KeyError:
        return UNKNOWN
    return suite.name if crypto_stores.id_store_holds(store, suite) else UNKNOWN


def _decoded(text, chars: Optional[int] = None) -> Optional[bytes]:
    if not isinstance(text, str) or not text:
        return None
    part = text[:chars] if chars is not None else text
    try:
        return base64.b64decode(part, validate=True)
    except (ValueError, binascii.Error):
        return None


def suite_of_header(store, raw: Optional[bytes], length: Optional[int] = None, registry=None) -> str:
    """The suite of a header store's value from its first bytes ``raw``: one with a header by its version and purpose
    bytes, and from version 4 on by the suite's id after them; a value with no such header by its length (``length``,
    in bytes, when known), among the suites of its kinds that have no version. UNKNOWN when neither names one suite."""
    reg = _registry(registry)
    if raw is None:
        return UNKNOWN
    usable = [s for kind in store.kinds for s in reg.of_kind(kind) if s.usable]
    if raw[:len(V2_MAGIC)] == V2_MAGIC and len(raw) >= HEADER_BYTES:
        found = [s for s in usable
                 if s.params.get("version") == raw[4] and s.params.get("purpose") == raw[5]]
        if raw[4] >= 4:          # the header names its suite (docs/design/vault-note-encryption-v1.md, section 4)
            named = "0x" + raw[HEADER_BYTES:HEADER_BYTES + 2].hex()
            found = [s for s in found if s.id == named]
    elif length is not None:
        found = [s for s in usable if "version" not in s.params and s.params.get("length") == length]
    else:
        found = []
    return found[0].name if len(found) == 1 else UNKNOWN


def suite_of_prefix(store, prefix, registry=None) -> str:
    """The suite of a header store's base64 value from its first HEADER_CHARS characters."""
    return suite_of_header(store, _decoded(prefix, HEADER_CHARS), registry=registry)


def suite_of_wrap_text(store, text, registry=None) -> str:
    """The suite of one whole base64 wrap of a header store (an entry of a JSON object of entries)."""
    raw = _decoded(text)
    return suite_of_header(store, raw, len(raw) if raw is not None else None, registry)


def _json(value):
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str):
        return None
    try:
        return json.loads(value)
    except ValueError:
        return None


def suite_of_versioned(store, value, registry=None) -> str:
    """The suite of a JSON value that names its version in ``store.version_member``: the one suite of the store's
    kinds with that version, or, for a value with no version member, the one usable suite with none."""
    obj = _json(value)
    if not isinstance(obj, dict):
        return UNKNOWN
    version = obj.get(store.version_member)
    reg = _registry(registry)
    found = [s for kind in store.kinds for s in reg.of_kind(kind) if s.usable and s.params.get("version") == version]
    return found[0].name if len(found) == 1 else UNKNOWN


def suites_of_entries(store, value, registry=None) -> list:
    """The suite of each entry of a JSON object of wraps (``store.entry_member`` of each entry); one UNKNOWN for a
    value that is not such an object, and one for each entry that holds no wrap."""
    obj = _json(value)
    if not isinstance(obj, dict):
        return [UNKNOWN]
    return [suite_of_wrap_text(store, e.get(store.entry_member) if isinstance(e, dict) else None, registry)
            for e in obj.values()]


def seal_label(store, metadata, has_password=None):
    """The label of a seal store's row: its JSON metadata's label member, or, for a table whose rows read an
    unrecorded label from whether the row has a password (UNLABELLED_SEAL), that reading. None when there is
    neither."""
    obj = _json(metadata)
    label = obj.get(store.label_member) if isinstance(obj, dict) else None
    if label is None and store.table in UNLABELLED_SEAL and has_password is not None:
        with_password, without = UNLABELLED_SEAL[store.table]
        label = with_password if has_password else without
    return label


# --------------------------------------------------------------------------- the answer

def _kinds_of_stores(registry) -> list:
    """Every kind a store holds, in the registry's order."""
    held = {k for s in crypto_stores.STORES for k in s.kinds}
    return [k.name for k in registry.kinds if k.name in held]


def counts(observations: Iterable[Tuple[object, str, int]], registry=None) -> dict:
    """The counts part of the answer from ``(store, suite name or UNKNOWN, count)``, each store of the list
    present whether anything was observed in it or not.

    ``stores``: per store, the count of each suite of its kinds and of ``unknown``. ``kinds``: per kind, the count
    of each of its suites over every store, and ``unknown`` over the stores of that kind alone; an unknown value of
    a store of more than one kind has no kind to be counted under, so it is counted in its store and in the
    answer's ``unknown`` only. ``unknown``: every value counted as unknown."""
    reg = _registry(registry)
    per_store = {(s.table, s.column): {} for s in crypto_stores.STORES}
    for store, name, n in observations:
        bucket = per_store[(store.table, store.column)]
        bucket[name] = bucket.get(name, 0) + int(n)
    kind_names = _kinds_of_stores(reg)
    per_kind = {k: {"suites": {}, "unknown": 0} for k in kind_names}
    stores, every_unknown = [], 0
    for s in crypto_stores.STORES:
        bucket = per_store[(s.table, s.column)]
        suites = [{"suite": x.name, "kind": x.kind, "count": bucket.get(x.name, 0)}
                  for kind in s.kinds for x in reg.of_kind(kind)]
        unknown = bucket.get(UNKNOWN, 0)
        every_unknown += unknown
        stores.append({"table": s.table, "column": s.column, "kinds": list(s.kinds), "made_by": s.made_by,
                       "told_by": s.told_by, "suites": suites, "unknown": unknown,
                       "total": sum(x["count"] for x in suites) + unknown})
        for x in suites:
            held = per_kind[x["kind"]]["suites"]
            held[x["suite"]] = held.get(x["suite"], 0) + x["count"]
        if len(s.kinds) == 1:
            per_kind[s.kinds[0]]["unknown"] += unknown
    kinds = []
    for kind in kind_names:
        entry = per_kind[kind]
        suites = [{"suite": x.name, "status": x.status, "count": entry["suites"].get(x.name, 0)}
                  for x in reg.of_kind(kind)]
        kinds.append({"kind": kind, "suites": suites, "unknown": entry["unknown"],
                      "total": sum(x["count"] for x in suites) + entry["unknown"]})
    return {"kinds": kinds, "stores": stores, "unknown": every_unknown}


def providers(provider_set=None) -> dict:
    """The crypto providers: those in use with their library and its version, those dropped because a self-test
    failed (by family, name and the kind of failure), the libraries this build links, and whether every provider
    passed its self-test."""
    if provider_set is None:
        from app.core.crypto_providers import PROVIDERS as provider_set
    report = provider_set.report()
    in_use = [{"family": p["family"], "name": p["name"], "library": p["library"], "version": p["version"]}
              for p in report["providers"]]
    dropped = [{"family": d["family"], "name": d["name"], "error": d["error"]} for d in report["dropped"]]
    return {"self_test": "failed" if dropped else "passed", "cross_check": report["cross_check"],
            "in_use": in_use, "dropped": dropped, "libraries": libraries()}


# Which OpenSSL an entry of ``libraries`` is: the one built into the cryptography package (its wheel carries its
# own, which the crypto providers use), the system's, which Python's ssl module links (the web server's TLS), or the
# one psycopg2-binary bundles with its libpq (the database connection's TLS).
IN_CRYPTOGRAPHY = "cryptography"
IN_PYTHON_SSL = "python-ssl"
IN_LIBPQ = "libpq"


@functools.lru_cache(maxsize=1)
def _libpq_openssl() -> Optional[str]:
    """The version of the OpenSSL psycopg2-binary bundles for libpq, read from that library: importing psycopg2 has
    already loaded it, and asking it for its version opens no database connection. None when it cannot be read, as
    when psycopg2 was built from source and libpq links the system's OpenSSL (said by the entry before). A library
    cannot change under a running process, so it is read once."""
    import ctypes
    import glob

    import psycopg2
    bundled = os.path.join(os.path.dirname(os.path.dirname(psycopg2.__file__)), "psycopg2_binary.libs")
    found = sorted(glob.glob(os.path.join(bundled, "libcrypto*")))
    if len(found) != 1:
        return None
    version = ctypes.CDLL(found[0]).OpenSSL_version
    version.restype, version.argtypes = ctypes.c_char_p, [ctypes.c_int]
    text = version(0)       # OPENSSL_VERSION: "OpenSSL 3.5.5 27 Jan 2026"
    return text.decode("ascii", "replace") if text else None


def libraries() -> list:
    """The crypto libraries this build links, with their versions (None where one cannot be read). There are three
    OpenSSLs, each said with ``linked_by``: the cryptography package's own, the system's, which Python's ssl module
    (and so the web server's TLS) uses, and the one psycopg2-binary bundles with libpq for the database connection.
    Their versions differ."""
    found = []
    try:
        import cryptography
        found.append({"name": "cryptography", "version": cryptography.__version__})
    except Exception:  # noqa: BLE001 -- said as unknown, never a failure of the inventory
        found.append({"name": "cryptography", "version": None})
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        found.append({"name": "OpenSSL", "version": backend.openssl_version_text(), "linked_by": IN_CRYPTOGRAPHY})
    except Exception:  # noqa: BLE001
        found.append({"name": "OpenSSL", "version": None, "linked_by": IN_CRYPTOGRAPHY})
    try:
        import ssl
        found.append({"name": "OpenSSL", "version": ssl.OPENSSL_VERSION, "linked_by": IN_PYTHON_SSL})
    except Exception:  # noqa: BLE001
        found.append({"name": "OpenSSL", "version": None, "linked_by": IN_PYTHON_SSL})
    try:
        found.append({"name": "OpenSSL", "version": _libpq_openssl(), "linked_by": IN_LIBPQ})
    except Exception:  # noqa: BLE001
        found.append({"name": "OpenSSL", "version": None, "linked_by": IN_LIBPQ})
    return found


def answer(observations, provider_report: dict, registry=None, unavailable: Optional[str] = None,
           profile: Optional[str] = None) -> dict:
    """The whole answer: the counts (absent, with ``counts_unavailable`` saying why, when the database was not
    read) and the providers; given the crypto profile in force, also ``profile``: whether each use meets it."""
    reg = _registry(registry)
    out = {"ok": True, "schema_version": SCHEMA_VERSION, "registry_schema_version": reg.schema_version}
    if unavailable is None:
        out.update(counts(observations, reg))
        out["counts_unavailable"] = None
    else:
        out.update({"kinds": None, "stores": None, "unknown": None, "counts_unavailable": unavailable})
    out["providers"] = provider_report
    if profile is not None:
        out["profile"] = profile_verdict(out, profile, reg)
    return out


# --------------------------------------------------------------------------- the profile

# The verdict for a use, and for the whole of what was counted.
MEETS = "meets"
SHORT = "does not meet"
CANNOT_TELL = "cannot tell"
# Nothing stored to judge: never "meets", since the first keys written may be suites the profile does not accept
# (``new_keys`` says which).
NOTHING = "nothing stored to judge"

# The setting that names the crypto profile in force, and what the answer says when it could not be read.
PROFILE_KEY = "crypto_profile"
PROFILE_NOT_READ = "not read"

# Where each component algorithm of the registry stands in the NSA's CNSA suites: "2.0" is listed in CNSA 2.0, or
# built only on algorithms it lists; "1.0" is listed in CNSA 1.0 and not in 2.0; "outside" is in neither. An
# algorithm not here has no rule, and a suite that uses one is not judged: the answer cannot tell. Appended at the
# end only.
CNSA = {
    "AES-256-GCM": "2.0",
    "AES-256 key wrap": "2.0",
    "SHA-384": "2.0",
    "SHA-512": "2.0",
    "HKDF-SHA384": "2.0",
    "HKDF-SHA512": "2.0",
    "HMAC-SHA384": "2.0",
    "HMAC-SHA512": "2.0",
    "PBKDF2-HMAC-SHA384": "2.0",
    "PBKDF2-HMAC-SHA512": "2.0",
    "ML-KEM-1024": "2.0",
    "MLKEM1024-P384": "2.0",
    "ML-DSA-87": "2.0",
    "ECDH P-384": "1.0",
    "ECDSA P-384 with SHA-384": "1.0",
    "SHA-256": "outside",
    "HKDF-SHA256": "outside",
    "HMAC-SHA256": "outside",
    "HMAC-SHA1": "outside",
    "PBKDF2-HMAC-SHA256": "outside",
    "Argon2id": "outside",
    "Fernet (AES-128-CBC with HMAC-SHA256)": "outside",
    "ECDSA P-256 with SHA-256": "outside",
    "Ed25519": "outside",
    "RSASSA-PKCS1-v1_5 with SHA-256": "outside",
    "RSASSA-PSS with SHA-256": "outside",
    "ML-KEM-768": "outside",
    "ML-KEM-768 with X25519": "outside",
    "ML-DSA-65": "outside",
    "ML-DSA-65 with ECDSA P-384": "outside",
    "HQC": "outside",
    "FN-DSA": "outside",
    "SLH-DSA": "outside",
    "ECDH P-256": "outside",
    "AES-128-GCM": "outside",
}
STANDING = {"2.0": "a CNSA 2.0 algorithm", "1.0": "a CNSA 1.0 algorithm, not CNSA 2.0",
            "outside": "outside CNSA 2.0", None: "no rule for it here, not judged"}

# The default profile accepts a suite whose registry status still lets it be read or written.
DEFAULT_STATUSES = ("preferred", "allowed", "legacy-read-only", "experimental")
PROFILES = ("default", "cnsa2")

LIMITS = ("Only the stored keys counted here are judged: transport (TLS, SFTP), the second factor and the browser's "
          "code are not. This software has not been validated or approved for national-security systems.")


def standing(alg: str) -> Optional[str]:
    """Where a component algorithm stands in the CNSA suites ("2.0", "1.0", "outside"), or None with no rule."""
    return CNSA.get(alg)


def suite_meets(suite, profile: str) -> Optional[bool]:
    """Whether ``profile`` accepts ``suite``: True, False, or None when it cannot be told (a component with no
    rule, a suite with no components, or a profile with no rule)."""
    if profile == "default":
        return suite.status in DEFAULT_STATUSES
    if profile == "cnsa2":
        found = [standing(c.alg) for c in suite.components]
        if any(s is not None and s != "2.0" for s in found):
            return False
        return True if found and None not in found else None
    return None


def _verdict(meets: list, unknown: int) -> str:
    if False in meets:
        return SHORT
    if None in meets or unknown:
        return CANNOT_TELL
    if not meets:
        return NOTHING
    return MEETS


def profile_verdict(counted: dict, profile: str, registry=None) -> dict:
    """Per use (kind) of what was counted, and over all of it, whether ``profile`` accepts the suites in use: every
    suite it does not accept is named with its count; a suite that cannot be judged, or any value counted as
    unknown, makes the verdict "cannot tell", never "meets". A use whose store also holds other kinds counts that
    store's unknown values as ``possibly_unknown``: they may be of this use. With nothing stored, the verdict says
    so, never "meets". ``new_keys``: whether the profile accepts the suite the registry prefers for each use, the
    suite a new key of it is written with. Only what the counts and the registry show is judged."""
    reg = _registry(registry)
    out = {"name": profile, "verdict": CANNOT_TELL, "uses": [], "short_of": [], "not_judged": [],
           "unknown": counted.get("unknown"), "statement": [], "limits": LIMITS, "new_keys": []}
    if counted.get("kinds") is None:
        return out
    shared = {}
    for store in counted.get("stores") or []:
        if len(store["kinds"]) > 1:
            for kind in store["kinds"]:
                shared[kind] = shared.get(kind, 0) + store["unknown"]
    every = []
    for kind in counted["kinds"]:
        for suite in reg.preferred(kind["kind"]):
            out["new_keys"].append({"kind": kind["kind"], "suite": suite.name,
                                    "meets": suite_meets(suite, profile)})
        suites = []
        for x in kind["suites"]:
            if not x["count"]:
                continue
            suite = reg.by_name(x["suite"])
            meets = suite_meets(suite, profile)
            parts = [{"role": c.role, "alg": c.alg, "cnsa": standing(c.alg)} for c in suite.components]
            suites.append({"suite": suite.name, "count": x["count"], "meets": meets, "components": parts})
            row = {"suite": suite.name, "kind": kind["kind"], "count": x["count"]}
            if meets is False:
                out["short_of"].append(row)
            elif meets is None:
                out["not_judged"].append(row)
            out["statement"].append("%s, %s (%d): %s." % (kind["kind"], suite.name, x["count"], "; ".join(
                "%s %s, %s" % (p["role"], p["alg"], STANDING[p["cnsa"]]) for p in parts)))
        possibly = shared.get(kind["kind"], 0)
        if suites or kind["unknown"] or possibly:
            meets = [s["meets"] for s in suites]
            every.extend(meets)
            out["uses"].append({"kind": kind["kind"], "verdict": _verdict(meets, kind["unknown"] + possibly),
                                "suites": suites, "unknown": kind["unknown"], "possibly_unknown": possibly})
    out["verdict"] = _verdict(every if profile in PROFILES else [None], counted["unknown"])
    return out


def read_profile() -> str:
    """The crypto profile in force, as the settings registry resolves it, or PROFILE_NOT_READ."""
    try:
        from app.core import settings_registry
        value = settings_registry.resolve(PROFILE_KEY)
    except Exception:  # noqa: BLE001 -- said as not read, and the verdict cannot tell
        return PROFILE_NOT_READ
    return value if isinstance(value, str) else PROFILE_NOT_READ


# --------------------------------------------------------------------------- the database

def observe(db, registry=None):
    """Read every store of the list from ``db`` and yield ``(store, suite name or UNKNOWN, count)``. Reads only."""
    from sqlalchemy import column, func, select, table

    reg = _registry(registry)
    for store in crypto_stores.STORES:
        value = column(store.column)
        if store.told_by == crypto_stores.LABEL and store.label_member is None:
            label = column(store.label_column)
            t = table(store.table, value, label)
            rows = db.execute(select(label, func.count()).select_from(t).where(value.isnot(None)).group_by(label))
            for got, n in rows:
                yield store, suite_of_label(store, got, reg), n
        elif store.told_by == crypto_stores.SUITE_ID:
            suite_id = column(store.id_column)
            t = table(store.table, value, suite_id)
            rows = db.execute(select(suite_id, func.count()).select_from(t).where(value.isnot(None))
                              .group_by(suite_id))
            for got, n in rows:
                yield store, suite_of_id(store, got, reg), n
        elif store.told_by == crypto_stores.HEADER and store.purpose is not None and store.entry_member is None:
            prefix = func.substr(value, 1, HEADER_CHARS)
            t = table(store.table, value)
            rows = db.execute(select(prefix, func.count()).select_from(t).where(value.isnot(None)).group_by(prefix))
            for got, n in rows:
                yield store, suite_of_prefix(store, got, reg), n
        else:
            yield from _observe_in_batches(db, store, reg)


def _observe_in_batches(db, store, reg):
    from sqlalchemy import column, select, table

    # Each batch starts after the last key read and is ordered by the key, both on the key's own type: one order
    # on every database, and the primary key's index serves each batch with no sort of the table.
    key, value = column("id"), column(store.column)
    wanted = [key, value]
    if store.label_member is not None:
        wanted.append(column(store.label_column))
        if store.table in UNLABELLED_SEAL:
            wanted.append(column("password_hash").isnot(None))
    t = table(store.table, key, value)
    last = None
    while True:
        query = select(*wanted).select_from(t).where(value.isnot(None)).order_by(key).limit(BATCH)
        if last is not None:
            query = query.where(key > last)
        rows = db.execute(query).all()
        if not rows:
            return
        for row in rows:
            if store.label_member is not None:
                has_password = row[3] if len(row) > 3 else None
                yield store, suite_of_label(store, seal_label(store, row[2], has_password), reg), 1
            elif store.entry_member is not None:
                for name in suites_of_entries(store, row[1], reg):
                    yield store, name, 1
            else:
                yield store, suite_of_versioned(store, row[1], reg), 1
        last = rows[-1][0]


def read(db, registry=None) -> list:
    """Every observation of ``db``, as a list; on PostgreSQL under the statement timeout, in a read-only
    transaction, both set for that transaction alone."""
    if db.get_bind().dialect.name == "postgresql":
        from sqlalchemy import text
        db.execute(text("SELECT set_config('statement_timeout', :ms, true), "
                        "set_config('transaction_read_only', 'on', true)"), {"ms": str(STATEMENT_MS)})
    try:
        return list(observe(db, registry))
    finally:
        db.rollback()


def from_the_database(seconds: float = SECONDS, provider_set=None) -> dict:
    """The answer, the counts read through this container's own database connection within ``seconds``: late or
    failing, the counts are left out and ``counts_unavailable`` says why, and the providers stand. What went wrong
    is written on standard error."""
    import threading
    import traceback

    report = providers(provider_set)
    try:
        from app.core import database
        database.initialize_consumers()
    except Exception:  # noqa: BLE001 -- the counts are not given; the providers stand
        traceback.print_exc()
        return answer((), report, unavailable=READ_FAILED, profile=read_profile())
    profile = read_profile()
    got = {}

    def work():
        try:
            with database.SessionLocal() as db:
                got["rows"] = read(db)
        except Exception:  # noqa: BLE001
            got["failed"] = True
            traceback.print_exc()

    worker = threading.Thread(target=work, name="crypto-inventory", daemon=True)
    worker.start()
    worker.join(seconds)
    if "rows" in got:
        return answer(got["rows"], report, profile=profile)
    return answer((), report, unavailable=READ_FAILED if got.get("failed") else READ_LATE.format(seconds=seconds),
                  profile=profile)
