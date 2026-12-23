"""The certificates that encrypt the vault's connections to its own database and cache (INTERNAL_TLS).

    python -m app.core.internal_tls ensure DIR [--force]
    python -m app.core.internal_tls status DIR
    python -m app.core.internal_tls probe

dockvault.py runs this in a short-lived container of the deployment's own image, with no network and the host's
folder for these files mounted at DIR, before it starts the containers (docs/design/database-and-cache-encryption.md).
``ensure`` makes what is missing and renews what is near its end; ``--force`` renews everything. ``status`` only
reads. Each prints one JSON line; the exit status is 0 when the files are usable afterwards, 1 otherwise. ``probe``
runs inside a vault container instead (dockvault.py asks it after turning encryption on): whether the vault reaches
the database and the cache with its own settings, and whether the database says that connection is encrypted.

The folder, as it is laid out:

    ca-key.pem                       the authority's private key (600); mounted into nothing else
    ca/ca.pem                        the authority's certificate (644), then any it replaced lately; the vault's
                                     containers trust it
    ca/vault-db.pem, ca/vault-redis.pem   copies of the two server certificates (no key), so the vault can warn
                                     before one ends (trust_report)
    db/server.pem, db/server-key.pem, db/ca.pem         the database's certificate and key
    redis/server.pem, redis/server-key.pem, redis/ca.pem   the cache's
    dates.json                       each certificate's dates (names and dates only), for dockvault.py status

Each installation has its own authority. It may only sign for the two service names, localhost and 127.0.0.1 (a
critical name constraint), and only certificates that are not authorities themselves. Keys are ECDSA P-384 and
everything is signed with SHA-384.
"""
from __future__ import annotations

import argparse
import datetime
import errno
import ipaddress
import json
import os
import secrets
import stat
import sys

# How long each lives, and how close to its end a start renews it: once less than half is left. The lives are long on
# purpose. Nothing revokes these certificates: what ends a key someone took is a new authority (python3 dockvault.py
# tls renew). Once the deployment has started healthy on it, the authority it replaced is taken out of every ca.pem
# (ensure with drop_previous), and nothing that authority signed is trusted any more. A short life would also end a
# key nobody knows was taken, sooner; the authority may sign only for the two service names and the local names, its
# key never leaves the host's tls/ folder, and the servers are reached only on the deployment's own network. What a
# short life would add is an outage: Docker restarts the containers after a reboot without running the renewal, so a
# deployment left alone would lose its database the day a certificate ends. The vault warns WARN_DAYS before any of
# them ends (trust_report).
CA_DAYS = 10 * 365
SERVER_DAYS = 5 * 365
CA_RENEW_DAYS = CA_DAYS // 2
SERVER_RENEW_DAYS = SERVER_DAYS // 2
WARN_DAYS = 60
# An authority that was replaced stays in ca/ca.pem, after the new one, while it is in date and the new one is younger
# than this, or until ensure runs with drop_previous (dockvault.py does, once a start after the renewal is healthy).
# The running vault reads that file at each new connection, and the running database and cache still present
# certificates of the old authority until they are started again: a renewal followed by a start that fails, or is
# stopped, then leaves the running deployment working.
PREVIOUS_KEPT_DAYS = 90

# The service folder and the name the vault connects to it by (the compose files' service names).
SERVERS = {"db": "vault-db", "redis": "vault-redis"}
# Also in every server certificate: the checks that run inside the server's own container connect to it by these.
LOCAL_NAMES = ("localhost",)
LOCAL_ADDRESSES = ("127.0.0.1",)

CA_KEY = "ca-key.pem"
CA_FOLDER = "ca"
CA_CERT = "ca.pem"
SERVER_CERT = "server.pem"
SERVER_KEY = "server-key.pem"
# The servers' certificates, copied into the authority's folder under their service names (ca/vault-db.pem).
COPY = "%s.pem"
# The dates of what ensure leaves, for dockvault.py's status lines, which read them without Docker: names and dates
# only, no key and no certificate.
DATES = "dates.json"

# Folders hold a private key (700) or only certificates (755); keys are 600, certificates 644.
PRIVATE_FOLDER = 0o700
PUBLIC_FOLDER = 0o755
KEY_MODE = 0o600
CERT_MODE = 0o644


def _crypto():
    """The cryptography names this module uses, imported when first needed (the module's constants are read by tests
    and tools that do not load the library)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    return x509, hashes, serialization, ec, ExtendedKeyUsageOID, NameOID


def server_names(service: str) -> tuple:
    """The DNS names and the addresses a server certificate for ``service`` (vault-db, vault-redis) names."""
    return (service,) + LOCAL_NAMES, LOCAL_ADDRESSES


def _now(now=None) -> datetime.datetime:
    return now if now is not None else datetime.datetime.now(datetime.timezone.utc)


def _not_after(cert) -> datetime.datetime:
    value = getattr(cert, "not_valid_after_utc", None)
    if value is None:                                  # cryptography before 42
        value = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return value


def _not_before(cert) -> datetime.datetime:
    value = getattr(cert, "not_valid_before_utc", None)
    if value is None:
        value = cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    return value


def _days_left(cert, now) -> int:
    return int((_not_after(cert) - now).total_seconds() // 86400)


def _write(path: str, data: bytes, mode: int) -> None:
    """Put ``data`` at ``path`` with ``mode``, whole or not at all: written to a new file beside it, made durable, then
    moved over the old one, so a reader sees the old file or the new one and never a part."""
    folder = os.path.dirname(path)
    temp = os.path.join(folder, ".%s.%s.tmp" % (os.path.basename(path), secrets.token_hex(6)))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp, mode)
        except OSError as exc:
            # A folder shared from another system (Docker Desktop's file sharing) may not take a mode. The file was
            # made with ``mode`` already, which the umask can only narrow, never widen.
            if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP):
                raise
        os.replace(temp, path)
    except BaseException:
        try:
            os.remove(temp)
        except OSError:
            pass
        raise


def _folder(path: str, mode: int) -> None:
    os.makedirs(path, mode=mode, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _open_to_others(path: str) -> bool:
    """Whether the private key at ``path``, a file of its own, lets its group or other users read or write it."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and bool(stat.S_IMODE(info.st_mode) & 0o077)


def _tighten(path: str) -> None:
    """Give a private key kept from an earlier run, or copied in by hand, the mode _write gives one (KEY_MODE) when
    its group or other users could read it. A link is left as it is, and so is a folder that takes no mode (one
    shared from another system)."""
    if _open_to_others(path):
        try:
            os.chmod(path, KEY_MODE)
        except OSError:
            pass


def _sweep(folder: str) -> None:
    """Remove what an earlier run of _write left when it was stopped between writing and moving: only names _write
    makes (.NAME.<12 hex>.tmp), which may hold a whole private key."""
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for name in names:
        stem, dot, ext = name.rpartition(".")
        token = stem.rpartition(".")[2]
        if (name.startswith(".") and dot and ext == "tmp" and len(token) == 12
                and all(ch in "0123456789abcdef" for ch in token)):
            try:
                os.remove(os.path.join(folder, name))
            except OSError:
                pass


def _read(path: str):
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        return None


def _certificates(data):
    """The certificates in PEM ``data``, in order; [] when there are none or they cannot be read."""
    x509 = _crypto()[0]
    if not data:
        return []
    try:
        return list(x509.load_pem_x509_certificates(data))
    except (ValueError, TypeError):
        return []


def _load_pair(cert_path: str, key_path: str):
    """(certificate, private key) from the two files, or (None, None) when either is missing, cannot be read, or the
    key is not the certificate's. The certificate is the file's first (ca/ca.pem holds others after it)."""
    _x509, _hashes, serialization, _ec, _eku, _oid = _crypto()
    cert_bytes, key_bytes = _read(cert_path), _read(key_path)
    if not cert_bytes or not key_bytes:
        return None, None
    found = _certificates(cert_bytes)
    if not found:
        return None, None
    cert = found[0]
    try:
        key = serialization.load_pem_private_key(key_bytes, password=None)
    except (ValueError, TypeError):
        return None, None
    public = serialization.PublicFormat.SubjectPublicKeyInfo
    encoding = serialization.Encoding.DER
    if cert.public_key().public_bytes(encoding, public) != key.public_key().public_bytes(encoding, public):
        return None, None
    return cert, key


def _key_pem(key) -> bytes:
    _x509, _hashes, serialization, _ec, _eku, _oid = _crypto()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _cert_pem(cert) -> bytes:
    _x509, _hashes, serialization, _ec, _eku, _oid = _crypto()
    return cert.public_bytes(serialization.Encoding.PEM)


def make_authority(now=None):
    """A new authority: (certificate, private key)."""
    x509, hashes, _serialization, ec, _eku, NameOID = _crypto()
    now = _now(now)
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DockVault"),
                      x509.NameAttribute(NameOID.COMMON_NAME,
                                         "DockVault database and cache authority %s" % secrets.token_hex(4))])
    permitted = [x509.DNSName(service) for service in SERVERS.values()]
    permitted += [x509.DNSName(name_) for name_ in LOCAL_NAMES]
    permitted += [x509.IPAddress(ipaddress.ip_network(address + "/32")) for address in LOCAL_ADDRESSES]
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=CA_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=None), critical=True)
            .add_extension(ski, critical=False)
            .sign(key, hashes.SHA384()))
    return cert, key


def make_server(service: str, ca_cert, ca_key, now=None):
    """A certificate for ``service`` signed by the authority: (certificate, private key). It ends with the authority
    if that comes first."""
    x509, hashes, _serialization, ec, ExtendedKeyUsageOID, NameOID = _crypto()
    now = _now(now)
    key = ec.generate_private_key(ec.SECP384R1())
    names, addresses = server_names(service)
    alt = [x509.DNSName(name_) for name_ in names] + [x509.IPAddress(ipaddress.ip_address(a)) for a in addresses]
    end = min(now + datetime.timedelta(days=SERVER_DAYS), _not_after(ca_cert))
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, service)]))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(alt), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA384()))
    return cert, key


def _issued_by(cert, ca_cert) -> bool:
    """Whether the authority ``ca_cert`` signed ``cert``."""
    if cert.issuer != ca_cert.subject:
        return False
    try:
        cert.verify_directly_issued_by(ca_cert)
    except Exception:  # noqa: BLE001 - any failure to verify is "not issued by it"
        return False
    return True


def _names_match(cert, service: str) -> bool:
    x509 = _crypto()[0]
    try:
        alt = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    names, addresses = server_names(service)
    return (sorted(alt.get_values_for_type(x509.DNSName)) == sorted(names)
            and sorted(str(a) for a in alt.get_values_for_type(x509.IPAddress)) == sorted(addresses))


def _summary(cert, now) -> dict:
    return {"not_before": _not_before(cert).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "not_after": _not_after(cert).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "days_left": _days_left(cert, now)}


def status(root: str, now=None) -> dict:
    """What the folder ``root`` holds, read only: for the authority and each server, its dates, or why it cannot be
    used ("missing", "unreadable or not its key", "not issued by the authority", "names", "expired"). ``usable``:
    every file is there and in date. ``key_open`` on an entry: its private key lets other users read it (it still
    works: the database and the cache use a copy only they can read; ensure takes it back)."""
    now = _now(now)
    out = {"usable": True, "certificates": {}}
    ca_cert, _ca_key = _load_pair(os.path.join(root, CA_FOLDER, CA_CERT), os.path.join(root, CA_KEY))
    entries = [("authority", ca_cert, None)]
    for folder, service in SERVERS.items():
        cert, _key = _load_pair(os.path.join(root, folder, SERVER_CERT), os.path.join(root, folder, SERVER_KEY))
        entries.append((service, cert, folder))
    for label, cert, folder in entries:
        if cert is None:
            missing = not os.path.exists(os.path.join(root, folder or CA_FOLDER,
                                                      SERVER_CERT if folder else CA_CERT))
            out["certificates"][label] = {"problem": "missing" if missing else "unreadable or not its key"}
            out["usable"] = False
            continue
        entry = _summary(cert, now)
        if _open_to_others(os.path.join(root, folder, SERVER_KEY) if folder else os.path.join(root, CA_KEY)):
            entry["key_open"] = True
        if folder is not None:
            if ca_cert is None or not _issued_by(cert, ca_cert):
                entry["problem"] = "not issued by the authority"
            elif not _names_match(cert, label):
                entry["problem"] = "names"
            elif _read(os.path.join(root, folder, CA_CERT)) != _read(os.path.join(root, CA_FOLDER, CA_CERT)):
                entry["problem"] = "its copy of the authority differs"
        if entry["days_left"] < 0 or now < _not_before(cert):
            entry.setdefault("problem", "expired" if entry["days_left"] < 0 else "not yet valid")
        if "problem" in entry:
            out["usable"] = False
        out["certificates"][label] = entry
    return out


def _trusted(ca_cert, earlier, now, keep=True) -> list:
    """What ca/ca.pem holds: ``ca_cert`` first, then, with ``keep``, each of ``earlier`` (what the file held before)
    that is another certificate, still in date, while ``ca_cert`` is younger than PREVIOUS_KEPT_DAYS; at most three in
    all."""
    out = [ca_cert]
    if keep and now - _not_before(ca_cert) < datetime.timedelta(days=PREVIOUS_KEPT_DAYS):
        for cert in earlier:
            if len(out) < 3 and _not_after(cert) > now and all(cert != kept for kept in out):
                out.append(cert)
    return out


def ensure(root: str, now=None, force: bool = False, drop_previous: bool = False) -> dict:
    """Make in ``root`` what is missing, and renew what is near its end (everything with ``force``): the authority
    when it is missing, unusable or has fewer than CA_RENEW_DAYS left, and with it both server certificates; a server
    certificate when it is missing, unusable, not the authority's, names other names, or has fewer than
    SERVER_RENEW_DAYS left. A renewed authority's predecessor stays trusted for a while (_trusted). With
    ``drop_previous`` (once the deployment runs on the current authority) every ca.pem holds the current authority
    only, unless this run renews the authority itself: then the running servers still present the replaced one's
    certificates, and it stays. Returns {"changed": [what was made], **status(root)}. Each file is replaced whole
    (_write), and what an interrupted run left half-written is removed first (_sweep); nothing else in ``root`` is
    touched."""
    now = _now(now)
    changed = []
    _folder(root, PRIVATE_FOLDER)
    _folder(os.path.join(root, CA_FOLDER), PUBLIC_FOLDER)
    for folder in ("", CA_FOLDER) + tuple(SERVERS):
        _sweep(os.path.join(root, folder) if folder else root)
    ca_cert_path, ca_key_path = os.path.join(root, CA_FOLDER, CA_CERT), os.path.join(root, CA_KEY)
    held = _certificates(_read(ca_cert_path))
    ca_cert, ca_key = _load_pair(ca_cert_path, ca_key_path)
    renew_ca = (force or ca_cert is None or _days_left(ca_cert, now) < CA_RENEW_DAYS
                or now < _not_before(ca_cert))
    _tighten(ca_key_path)
    if renew_ca:
        ca_cert, ca_key = make_authority(now)
        # The key first: a certificate whose key is not there yet would read as unusable, never as another's.
        _write(ca_key_path, _key_pem(ca_key), KEY_MODE)
        changed.append("authority")
    else:
        held = held[1:]
    ca_pem = b"".join(_cert_pem(cert) for cert in _trusted(ca_cert, held, now, keep=renew_ca or not drop_previous))
    if _read(ca_cert_path) != ca_pem:
        _write(ca_cert_path, ca_pem, CERT_MODE)
    for folder, service in SERVERS.items():
        path = os.path.join(root, folder)
        _folder(path, PRIVATE_FOLDER)
        cert_path, key_path = os.path.join(path, SERVER_CERT), os.path.join(path, SERVER_KEY)
        _tighten(key_path)
        cert, _key = _load_pair(cert_path, key_path)
        if (renew_ca or cert is None or not _issued_by(cert, ca_cert) or not _names_match(cert, service)
                or _days_left(cert, now) < SERVER_RENEW_DAYS or now < _not_before(cert)):
            cert, key = make_server(service, ca_cert, ca_key, now)
            _write(key_path, _key_pem(key), KEY_MODE)
            _write(cert_path, _cert_pem(cert), CERT_MODE)
            changed.append(service)
        if _read(os.path.join(path, CA_CERT)) != ca_pem:
            _write(os.path.join(path, CA_CERT), ca_pem, CERT_MODE)
        copy = os.path.join(root, CA_FOLDER, COPY % service)
        if _read(copy) != _cert_pem(cert):
            _write(copy, _cert_pem(cert), CERT_MODE)
    result = status(root, now)
    result["changed"] = changed
    dates = {label: {key: entry[key] for key in ("not_before", "not_after") if key in entry}
             for label, entry in result["certificates"].items()}
    dates = json.dumps({"certificates": dates}, sort_keys=True).encode()
    if _read(os.path.join(root, DATES)) != dates:
        _write(os.path.join(root, DATES), dates, CERT_MODE)
    return result


# What the vault itself says about them, read from what it trusts (INTERNAL_TLS_CA_FILE and the copies beside it).
_WHAT = {"authority": "The authority that signs the database's and the cache's certificates",
         "vault-db": "The database's certificate", "vault-redis": "The cache's certificate"}
_REACH = {"authority": "the database and the cache", "vault-db": "the database", "vault-redis": "the cache"}


def trust_report(ca_file: str, now=None) -> dict:
    """What the vault can tell of the certificates its connections to the database and the cache rely on, from the
    files it trusts: the authority (the first certificate in ``ca_file``) and the copies of the two server
    certificates beside it (vault-db.pem, vault-redis.pem; absent where the servers' certificates were made
    elsewhere). The one that ends first decides, unless one is not valid yet: {"state": "ok" | "ending" (WARN_DAYS or
    fewer left) | "ended" | "not yet valid" | "unreadable", "what": its label, "date": YYYY-MM-DD (its end, or its
    start when not valid yet), "days_left": n, "ours": whether the copies were there}. Names and dates only."""
    now = _now(now)
    found = _certificates(_read(ca_file))
    if not found:
        return {"state": "unreadable", "what": "authority", "ours": False}
    entries = [("authority", found[0])]
    folder = os.path.dirname(ca_file)
    for service in SERVERS.values():
        copy = _certificates(_read(os.path.join(folder, COPY % service)))
        if copy:
            entries.append((service, copy[0]))
    ours = len(entries) > 1
    early = [(label, cert) for label, cert in entries if now < _not_before(cert)]
    if early:
        label, cert = early[0]
        return {"state": "not yet valid", "what": label, "date": _not_before(cert).strftime("%Y-%m-%d"),
                "days_left": _days_left(cert, now), "ours": ours}
    label, cert = min(entries, key=lambda entry: _not_after(entry[1]))
    days = _days_left(cert, now)
    state = "ended" if days < 0 else "ending" if days <= WARN_DAYS else "ok"
    return {"state": state, "what": label, "date": _not_after(cert).strftime("%Y-%m-%d"), "days_left": days,
            "ours": ours}


def notice(report: dict):
    """The sentence an administrator is shown for ``report`` (trust_report), or None when there is nothing to say."""
    state, label = report.get("state"), report.get("what") or "authority"
    what, reach = _WHAT.get(label, _WHAT["authority"]), _REACH.get(label, _REACH["authority"])
    fix = ("Run python3 dockvault.py tls renew on the server (it restarts the deployment)." if report.get("ours")
           else "Renew it where it was made, and give the vault the new authority (INTERNAL_TLS_CA_FILE).")
    if state == "ending":
        return ("%s ends on %s, in %d days; after that the vault cannot open new connections to %s. %s"
                % (what, report["date"], max(report["days_left"], 0), reach, fix))
    if state == "ended":
        return "%s ended on %s: the vault cannot open new connections to %s. %s" % (what, report["date"], reach, fix)
    if state == "not yet valid":
        return ("%s is valid only from %s: the server's clock was ahead when it was made, or is behind now. Set the "
                "clock right, then run python3 dockvault.py tls renew on the server." % (what, report["date"]))
    if state == "unreadable":
        return ("The vault cannot read the authority it checks the database's and the cache's certificates with "
                "(INTERNAL_TLS_CA_FILE).")
    return None


_LOGGED = {"at": None, "state": None}


def watch(ca_file: str, now=None, log=None) -> str:
    """trust_report's state for /health, and a warning in the log when it is not "ok": when it changes, and once a
    day while it lasts (/health is asked every 30 seconds)."""
    now = _now(now)
    report = trust_report(ca_file, now)
    state = report["state"]
    if state != "ok" and (_LOGGED["state"] != state or _LOGGED["at"] is None
                          or now - _LOGGED["at"] >= datetime.timedelta(days=1)):
        if log is None:
            import logging
            log = logging.getLogger(__name__).warning
        log(notice(report))
        _LOGGED.update(at=now, state=state)
    elif state == "ok":
        _LOGGED.update(at=None, state=state)
    return state


def probe() -> dict:
    """From inside a vault container, with the vault's own settings and clients (app/core/database.py): whether a
    query reaches the database and whether the database says that connection is encrypted (pg_stat_ssl), and whether
    the cache answers a ping. The vault's health answer stays up through a cache outage, so it cannot prove this.
    Booleans and the TLS version only; a failure is named by its type, never its text."""
    out = {"internal_tls": None, "database": {"ok": False, "ssl": False}, "cache": {"ok": False}}
    try:
        # The settings as the vault's own processes read them: until the runtime is initialized they are the
        # import-time defaults (INTERNAL_TLS off whatever the environment says).
        from app.core.config import initialize_runtime, settings
        initialize_runtime(interactive=False)
        out["internal_tls"] = bool(settings.internal_tls)
        from sqlalchemy import text

        from app.core import database
        with database._require_engine().connect() as conn:
            row = conn.execute(text("select ssl, version from pg_stat_ssl where pid = pg_backend_pid()")).first()
        out["database"] = {"ok": True, "ssl": bool(row and row[0]), "version": (row[1] if row and row[0] else None)}
    except Exception as exc:  # noqa: BLE001 - any failure is "not reached"; its type says which
        out["database"]["error"] = type(exc).__name__
    try:
        from app.core import database
        out["cache"] = {"ok": database.redis_client.ping() is True}
    except Exception as exc:  # noqa: BLE001
        out["cache"]["error"] = type(exc).__name__
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.core.internal_tls")
    parser.add_argument("action", choices=("ensure", "status", "probe"))
    parser.add_argument("folder", nargs="?")
    parser.add_argument("--force", action="store_true", help="renew the authority and both certificates now")
    parser.add_argument("--drop-previous", action="store_true",
                        help="trust only the current authority (the deployment runs on it)")
    args = parser.parse_args(argv)
    if args.action == "probe":
        result = probe()
        print(json.dumps(result, sort_keys=True))
        return 0 if result["database"]["ok"] and result["cache"]["ok"] else 1
    if not args.folder:
        parser.error("%s needs the folder" % args.action)
    try:
        if args.action == "ensure":
            result = ensure(args.folder, force=args.force, drop_previous=args.drop_previous)
        else:
            result = status(args.folder)
    except OSError as exc:
        # The reason, never a file's content: names and an errno only.
        print(json.dumps({"usable": False, "error": "%s: %s" % (type(exc).__name__, exc.strerror or exc)}))
        return 1
    result["ok"] = True
    print(json.dumps(result, sort_keys=True))
    return 0 if result["usable"] else 1


if __name__ == "__main__":
    from app.core import host_process
    host_process.goes_first()
    sys.exit(main())
