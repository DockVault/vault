"""The certificates for the vault's encrypted connections to its database and cache (app/core/internal_tls.py),
offline: what ensure makes, what it keeps, what it renews, and that what it makes holds up in a real TLS handshake
with full verification.

docs/design/database-and-cache-encryption.md says why each is so. test_internal_tls_live.py proves the same
certificates on a running stack.
"""
import datetime
import errno
import json
import os
import socket
import ssl
import stat
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from app.core import internal_tls as it

pytestmark = pytest.mark.unit

NOW = datetime.datetime(2026, 12, 18, 12, 0, tzinfo=datetime.timezone.utc)


def _cert(root, *parts):
    with open(os.path.join(root, *parts), "rb") as handle:
        return x509.load_pem_x509_certificate(handle.read())


def _bytes(root, *parts):
    with open(os.path.join(root, *parts), "rb") as handle:
        return handle.read()


def _usages(usage):
    """The names of the key usages ``usage`` (a KeyUsage) allows."""
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
             "key_cert_sign", "crl_sign")
    return {name for name in names if getattr(usage, name)}


def test_a_first_ensure_makes_the_authority_and_both_server_certificates(tmp_path):
    root = str(tmp_path / "tls")
    result = it.ensure(root, now=NOW)
    assert result["usable"] is True
    assert result["changed"] == ["authority", "vault-db", "vault-redis"]
    ca = _cert(root, "ca", "ca.pem")
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0
    nc = ca.extensions.get_extension_for_class(x509.NameConstraints)
    assert nc.critical is True
    permitted = {str(getattr(n, "value", n)) for n in nc.value.permitted_subtrees}
    assert permitted == {"vault-db", "vault-redis", "localhost", "127.0.0.1/32"}
    assert isinstance(ca.public_key(), ec.EllipticCurvePublicKey) and ca.public_key().curve.name == "secp384r1"
    # The authority signs certificates (and revocation lists) and nothing else; a server signs its handshakes only,
    # as a server.
    usage = ca.extensions.get_extension_for_class(x509.KeyUsage)
    assert usage.critical is True
    assert _usages(usage.value) == {"key_cert_sign", "crl_sign"}
    with pytest.raises(x509.ExtensionNotFound):
        ca.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    for folder, service in it.SERVERS.items():
        cert = _cert(root, folder, "server.pem")
        cert.verify_directly_issued_by(ca)
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
        assert usage.critical is True and _usages(usage.value) == {"digital_signature"}
        assert list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [
            ExtendedKeyUsageOID.SERVER_AUTH]
        alt = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert sorted(alt.get_values_for_type(x509.DNSName)) == sorted([service, "localhost"])
        assert [str(a) for a in alt.get_values_for_type(x509.IPAddress)] == ["127.0.0.1"]
        assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
        assert cert.signature_hash_algorithm.name == "sha384"
        assert _bytes(root, folder, "ca.pem") == _bytes(root, "ca", "ca.pem")
        days = (cert.not_valid_after_utc - NOW).days
        assert days == it.SERVER_DAYS - 1 or days == it.SERVER_DAYS
    assert (ca.not_valid_after_utc - NOW).days in (it.CA_DAYS - 1, it.CA_DAYS)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_a_key_others_can_read_is_said_and_closed_again_by_the_next_ensure(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    keys = [os.path.join(root, "ca-key.pem")] + [os.path.join(root, f, "server-key.pem") for f in it.SERVERS]
    for key in keys:
        os.chmod(key, 0o644)                           # as a copy by hand leaves it
    said = it.status(root, now=NOW)
    assert said["usable"] is True                       # the servers still work: they read a copy of their own
    assert {label for label, entry in said["certificates"].items() if entry.get("key_open")} == {
        "authority", "vault-db", "vault-redis"}
    result = it.ensure(root, now=NOW)
    assert result["changed"] == []                       # kept, not made again
    assert [stat.S_IMODE(os.stat(key).st_mode) for key in keys] == [0o600] * 3
    assert not [label for label, entry in result["certificates"].items() if entry.get("key_open")]


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_keys_are_only_their_owners_and_the_folders_are_closed(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)

    def mode(*parts):
        return stat.S_IMODE(os.stat(os.path.join(root, *parts)).st_mode)

    assert mode() == 0o700
    assert mode("ca-key.pem") == 0o600
    assert mode("ca") == 0o755 and mode("ca", "ca.pem") == 0o644
    for folder in it.SERVERS:
        assert mode(folder) == 0o700
        assert mode(folder, "server-key.pem") == 0o600
        assert mode(folder, "server.pem") == 0o644
    # The vault's folder (mounted into the vault containers) holds no private key: the authority's certificate and
    # copies of the two server certificates.
    assert sorted(os.listdir(os.path.join(root, "ca"))) == ["ca.pem", "vault-db.pem", "vault-redis.pem"]
    for name in os.listdir(os.path.join(root, "ca")):
        assert mode("ca", name) == 0o644
        with open(os.path.join(root, "ca", name), "rb") as handle:
            assert b"PRIVATE" not in handle.read()
    # Nothing left behind from the whole-file writes.
    for _dirpath, _dirs, files in os.walk(root):
        assert not [f for f in files if f.endswith(".tmp")]


def test_a_second_ensure_changes_nothing(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    before = {p: _bytes(root, *p) for p in [("ca-key.pem",), ("ca", "ca.pem"), ("db", "server.pem"),
                                             ("db", "server-key.pem"), ("redis", "server.pem")]}
    result = it.ensure(root, now=NOW + datetime.timedelta(days=30))
    assert result["changed"] == [] and result["usable"] is True
    assert {p: _bytes(root, *p) for p in before} == before


def test_a_server_certificate_near_its_end_is_renewed_under_the_same_authority(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    ca_before = _bytes(root, "ca", "ca.pem")
    db_before = _bytes(root, "db", "server.pem")
    later = NOW + datetime.timedelta(days=it.SERVER_DAYS - it.SERVER_RENEW_DAYS + 1)
    result = it.ensure(root, now=later)
    assert result["changed"] == ["vault-db", "vault-redis"]
    assert _bytes(root, "ca", "ca.pem") == ca_before
    assert _bytes(root, "db", "server.pem") != db_before
    _cert(root, "db", "server.pem").verify_directly_issued_by(_cert(root, "ca", "ca.pem"))


def test_an_authority_near_its_end_is_renewed_and_takes_both_certificates_with_it(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    ca_before = _bytes(root, "ca", "ca.pem")
    later = NOW + datetime.timedelta(days=it.CA_DAYS - it.CA_RENEW_DAYS + 1)
    result = it.ensure(root, now=later)
    assert result["changed"] == ["authority", "vault-db", "vault-redis"]
    ca = _cert(root, "ca", "ca.pem")
    assert _bytes(root, "ca", "ca.pem") != ca_before
    for folder in it.SERVERS:
        _cert(root, folder, "server.pem").verify_directly_issued_by(ca)
        assert _bytes(root, folder, "ca.pem") == _bytes(root, "ca", "ca.pem")


def test_a_server_certificate_never_outlives_its_authority(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    # The authority has CA_RENEW_DAYS + 10 days left: kept. A server certificate made then ends with it.
    later = NOW + datetime.timedelta(days=it.CA_DAYS - it.CA_RENEW_DAYS - 10)
    it.ensure(root, now=later)
    ca = _cert(root, "ca", "ca.pem")
    for folder in it.SERVERS:
        assert _cert(root, folder, "server.pem").not_valid_after_utc <= ca.not_valid_after_utc


def test_the_certificates_live_for_years_and_are_renewed_once_half_is_left(tmp_path):
    # Nothing restarts a deployment through the tool on its own (Docker restarts the containers after a reboot without
    # renewing): two years later nothing needs renewing yet, and a server certificate is renewed only past its half.
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    assert (_cert(root, "ca", "ca.pem").not_valid_after_utc - NOW).days >= 10 * 365 - 1
    assert (_cert(root, "db", "server.pem").not_valid_after_utc - NOW).days >= 5 * 365 - 1
    assert it.ensure(root, now=NOW + datetime.timedelta(days=2 * 365))["changed"] == []
    half = NOW + datetime.timedelta(days=it.SERVER_DAYS - it.SERVER_RENEW_DAYS + 1)
    assert it.SERVER_RENEW_DAYS == it.SERVER_DAYS // 2 and it.CA_RENEW_DAYS == it.CA_DAYS // 2
    assert it.ensure(root, now=half)["changed"] == ["vault-db", "vault-redis"]


def _authorities(root):
    return x509.load_pem_x509_certificates(_bytes(root, "ca", "ca.pem"))


def test_a_renewed_authority_keeps_the_servers_that_still_run_trusted(tmp_path):
    # The running vault reads ca/ca.pem at each new connection; the running database and cache present the
    # certificates they were started with. A renewal that a failed or stopped start follows must leave those trusted.
    root = str(tmp_path / "tls")
    it.ensure(root)
    running = tmp_path / "running"
    running.mkdir()
    for name in ("server.pem", "server-key.pem"):
        (running / name).write_bytes(_bytes(root, "db", name))
    before = _bytes(root, "ca", "ca.pem")
    assert it.ensure(root, force=True)["changed"] == ["authority", "vault-db", "vault-redis"]
    trust = os.path.join(root, "ca", "ca.pem")
    assert _handshake(str(tmp_path), "running", "vault-db", trust)[0] == b"ok"
    assert _handshake(root, "db", "vault-db", trust)[0] == b"ok"
    new, old = _authorities(root)
    assert it._cert_pem(old) == before and new != old
    _cert(root, "db", "server.pem").verify_directly_issued_by(new)
    for folder in it.SERVERS:
        assert _bytes(root, folder, "ca.pem") == _bytes(root, "ca", "ca.pem")
    assert it.status(root)["usable"] is True
    # A second ensure keeps both, and changes nothing.
    assert it.ensure(root)["changed"] == [] and _bytes(root, "ca", "ca.pem") == _bytes(root, "db", "ca.pem")
    assert len(_authorities(root)) == 2


def test_a_renewal_stopped_after_the_new_key_keeps_the_old_authority_trusted(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    before = _bytes(root, "ca", "ca.pem")
    _cert_unused, key = it.make_authority(NOW)
    (tmp_path / "tls" / "ca-key.pem").write_bytes(it._key_pem(key))     # the key was written, then the run stopped
    assert it.ensure(root, now=NOW)["changed"] == ["authority", "vault-db", "vault-redis"]
    assert it._cert_pem(_authorities(root)[1]) == before


def test_a_replaced_authority_is_dropped_once_the_new_one_has_settled(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    it.ensure(root, now=NOW, force=True)
    it.ensure(root, now=NOW, force=True)
    assert len(_authorities(root)) == 3
    it.ensure(root, now=NOW, force=True)
    assert len(_authorities(root)) == 3, "at most three"
    settled = NOW + datetime.timedelta(days=it.PREVIOUS_KEPT_DAYS + 1)
    assert it.ensure(root, now=settled)["changed"] == []
    assert len(_authorities(root)) == 1
    assert _bytes(root, "db", "ca.pem") == _bytes(root, "ca", "ca.pem")


def test_once_the_deployment_runs_on_the_new_authority_only_it_is_trusted(tmp_path):
    # A renewal ends a key someone took only when the authority it replaced stops being trusted: dockvault.py asks for
    # that (drop_previous) once a start after the renewal is healthy, well before PREVIOUS_KEPT_DAYS.
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    it.ensure(root, now=NOW, force=True)
    assert len(_authorities(root)) == 2
    current = _authorities(root)[0]
    result = it.ensure(root, now=NOW + datetime.timedelta(minutes=5), drop_previous=True)
    assert result["changed"] == [] and result["usable"], result
    assert _authorities(root) == [current]
    for folder in ("db", "redis"):
        assert _bytes(root, folder, "ca.pem") == _bytes(root, "ca", "ca.pem")


def test_a_run_that_renews_the_authority_keeps_the_one_it_replaced_even_when_asked_to_drop(tmp_path):
    # The servers that run still present the replaced authority's certificates until they are started again.
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    before = _authorities(root)[0]
    it.ensure(root, now=NOW, force=True, drop_previous=True)
    assert _authorities(root)[1:] == [before]


def test_what_a_stopped_run_left_half_written_is_removed_and_nothing_else(tmp_path):
    # _write writes a new file beside the old one and moves it over; a run killed between the two leaves the new file,
    # which may hold a whole private key, under a name only _write makes.
    root = tmp_path / "tls"
    it.ensure(str(root), now=NOW)
    left = [root / ".ca-key.pem.0123456789ab.tmp", root / "db" / ".server-key.pem.abcdef012345.tmp",
            root / "ca" / ".ca.pem.00aa11bb22cc.tmp", root / "redis" / ".server-key.pem.ffffffffffff.tmp"]
    others = [root / "db" / ".server-key.pem.tmp", root / "db" / ".server-key.pem.0123456789AB.tmp",
              root / "redis" / "notes.txt", root / ".backup.0123456789ab.old"]
    for path in left + others:
        path.write_bytes(b"x")
    assert it.ensure(str(root), now=NOW)["changed"] == []
    assert [p.name for p in left if p.exists()] == []
    assert [p.name for p in others if not p.exists()] == []


# Named, not numbered: errno.ENOTSUP is 95 on Linux and 129 on Windows, and a test's id must be the same on both.
@pytest.mark.parametrize("code", [errno.EPERM, errno.ENOTSUP], ids=["EPERM", "ENOTSUP"])
def test_a_shared_folder_that_takes_no_mode_does_not_stop_ensure(tmp_path, monkeypatch, code):
    # Docker Desktop's file sharing may refuse a mode on a file; each is made with its mode already.
    real = os.chmod

    def chmod(path, mode, *a, **k):
        if os.path.basename(str(path)).endswith(".tmp"):
            raise OSError(code, os.strerror(code))
        return real(path, mode, *a, **k)
    monkeypatch.setattr(it.os, "chmod", chmod)
    result = it.ensure(str(tmp_path / "tls"), now=NOW)
    assert result["usable"] and result["changed"] == ["authority", "vault-db", "vault-redis"]


def test_another_error_setting_a_mode_stops_ensure(tmp_path, monkeypatch):
    real = os.chmod

    def chmod(path, mode, *a, **k):
        if os.path.basename(str(path)).endswith(".tmp"):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real(path, mode, *a, **k)
    monkeypatch.setattr(it.os, "chmod", chmod)
    with pytest.raises(OSError):
        it.ensure(str(tmp_path / "tls"), now=NOW)


def test_force_renews_everything(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    key_before = _bytes(root, "ca-key.pem")
    result = it.ensure(root, now=NOW, force=True)
    assert result["changed"] == ["authority", "vault-db", "vault-redis"]
    assert _bytes(root, "ca-key.pem") != key_before


@pytest.mark.parametrize("damage", ["delete-cert", "garble-cert", "swap-key", "other-authority"])
def test_a_server_certificate_that_cannot_be_used_is_made_again(tmp_path, damage):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    cert_path = os.path.join(root, "redis", "server.pem")
    if damage == "delete-cert":
        os.remove(cert_path)
    elif damage == "garble-cert":
        with open(cert_path, "wb") as handle:
            handle.write(b"-----BEGIN CERTIFICATE-----\nnot one\n-----END CERTIFICATE-----\n")
    elif damage == "swap-key":
        with open(os.path.join(root, "db", "server-key.pem"), "rb") as src:
            other = src.read()
        with open(os.path.join(root, "redis", "server-key.pem"), "wb") as dst:
            dst.write(other)
    else:
        other_root = str(tmp_path / "other")
        it.ensure(other_root, now=NOW)
        for name in ("server.pem", "server-key.pem"):
            with open(os.path.join(other_root, "redis", name), "rb") as src, \
                    open(os.path.join(root, "redis", name), "wb") as dst:
                dst.write(src.read())
    assert it.status(root, now=NOW)["usable"] is False
    result = it.ensure(root, now=NOW)
    assert result["changed"] == ["vault-redis"] and result["usable"] is True
    _cert(root, "redis", "server.pem").verify_directly_issued_by(_cert(root, "ca", "ca.pem"))


def test_status_names_an_expired_certificate_and_changes_nothing(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    before = _bytes(root, "db", "server.pem")
    result = it.status(root, now=NOW + datetime.timedelta(days=it.SERVER_DAYS + 2))
    assert result["usable"] is False
    assert result["certificates"]["vault-db"]["problem"] == "expired"
    assert result["certificates"]["authority"].get("problem") is None
    assert _bytes(root, "db", "server.pem") == before


def test_status_of_an_empty_folder_says_missing(tmp_path):
    result = it.status(str(tmp_path), now=NOW)
    assert result["usable"] is False
    assert {entry["problem"] for entry in result["certificates"].values()} == {"missing"}


def test_the_command_prints_one_json_line_and_says_whether_the_files_are_usable(tmp_path, capsys):
    root = str(tmp_path / "tls")
    assert it.main(["status", root]) == 1
    assert json.loads(capsys.readouterr().out)["usable"] is False
    assert it.main(["ensure", root]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["usable"] is True and out["changed"]
    # What it prints never holds a key.
    assert "PRIVATE KEY" not in json.dumps(out)


def test_the_command_drops_a_replaced_authority_when_asked(tmp_path, capsys):
    root = str(tmp_path / "tls")
    assert it.main(["ensure", root]) == 0
    assert it.main(["ensure", root, "--force"]) == 0
    assert len(_authorities(root)) == 2
    capsys.readouterr()
    assert it.main(["ensure", root, "--drop-previous"]) == 0
    assert json.loads(capsys.readouterr().out)["changed"] == []
    assert len(_authorities(root)) == 1


def test_ensure_leaves_the_dates_for_status_and_nothing_else(tmp_path):
    # dockvault.py's status lines read the dates from this file without Docker; it holds names and dates only.
    root = str(tmp_path / "tls")
    it.ensure(root, now=NOW)
    with open(os.path.join(root, it.DATES), encoding="utf-8") as handle:
        dates = json.load(handle)
    assert set(dates["certificates"]) == {"authority", "vault-db", "vault-redis"}
    assert dates["certificates"]["vault-db"]["not_after"] == \
        _cert(root, "db", "server.pem").not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    text = json.dumps(dates)
    assert "BEGIN" not in text and "KEY" not in text.upper().replace("CERTIFICATES", "")
    # Renewal brings it up to date.
    later = NOW + datetime.timedelta(days=it.SERVER_DAYS - it.SERVER_RENEW_DAYS + 1)
    it.ensure(root, now=later)
    with open(os.path.join(root, it.DATES), encoding="utf-8") as handle:
        assert json.load(handle)["certificates"]["vault-redis"]["not_after"] == \
            _cert(root, "redis", "server.pem").not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _serve_once(folder, ready, done):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(os.path.join(folder, "server.pem"), os.path.join(folder, "server-key.pem"))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        ready.append(listener.getsockname()[1])
        listener.settimeout(10)
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            try:
                with context.wrap_socket(conn, server_side=True) as tls:
                    tls.sendall(b"ok")
            except (ssl.SSLError, OSError):
                pass
        done.set()


def _handshake(root, folder, server_hostname, cafile):
    ready, done = [], threading.Event()
    thread = threading.Thread(target=_serve_once, args=(os.path.join(root, folder), ready, done), daemon=True)
    thread.start()
    for _ in range(100):
        if ready:
            break
        threading.Event().wait(0.02)
    client = ssl.create_default_context(cafile=cafile)
    try:
        with socket.create_connection(("127.0.0.1", ready[0]), timeout=10) as raw:
            with client.wrap_socket(raw, server_hostname=server_hostname) as tls:
                return tls.recv(2), tls.version()
    finally:
        thread.join(15)


def test_a_client_with_full_verification_accepts_the_database_and_the_cache(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root)
    ca = os.path.join(root, "ca", "ca.pem")
    assert _handshake(root, "db", "vault-db", ca) == (b"ok", "TLSv1.3")
    assert _handshake(root, "redis", "vault-redis", ca) == (b"ok", "TLSv1.3")
    assert _handshake(root, "redis", "localhost", ca)[0] == b"ok"


def test_a_client_refuses_the_wrong_name_and_another_installations_authority(tmp_path):
    root = str(tmp_path / "tls")
    it.ensure(root)
    with pytest.raises(ssl.SSLCertVerificationError):
        # The cache's certificate is not the database's.
        _handshake(root, "redis", "vault-db", os.path.join(root, "ca", "ca.pem"))
    other = str(tmp_path / "other")
    it.ensure(other)
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(root, "db", "vault-db", os.path.join(other, "ca", "ca.pem"))


def test_the_authority_cannot_sign_for_another_name(tmp_path):
    # The name constraint holds in a real handshake: a certificate the authority signs for a name outside it is
    # refused, though the authority's own signature on it is good.
    root = str(tmp_path / "tls")
    it.ensure(root)
    from cryptography.hazmat.primitives import serialization
    ca_cert = _cert(root, "ca", "ca.pem")
    with open(os.path.join(root, "ca-key.pem"), "rb") as handle:
        ca_key = serialization.load_pem_private_key(handle.read(), password=None)
    cert, key = it.make_server("bank.example", ca_cert, ca_key)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "server.pem").write_bytes(it._cert_pem(cert))
    (outside / "server-key.pem").write_bytes(it._key_pem(key))
    cert.verify_directly_issued_by(ca_cert)
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(str(tmp_path), "outside", "bank.example", os.path.join(root, "ca", "ca.pem"))


def _posix_mode_tests_and_their_windows_skips(source):
    """For each test in ``source`` (at the top level or in a class): whether it reads or sets a POSIX mode (S_IMODE(,
    any .chmod(, or a call to a helper of the module that does), and how many skips on Windows it carries (a skipif on
    os.name or sys.platform, written out or through a name the module binds to one)."""
    import ast

    def text(node):
        return ast.unparse(node)

    def windows_skip(expr):
        said = text(expr)
        return "skipif" in said and ("os.name ==" in said or "sys.platform" in said)

    tree = ast.parse(source)
    named = {target.id for node in tree.body if isinstance(node, ast.Assign) and windows_skip(node.value)
             for target in node.targets if isinstance(target, ast.Name)}
    helpers = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)
               and not node.name.startswith("test_") and ("S_IMODE(" in text(node) or ".chmod(" in text(node))}
    tests = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
    tests += [item for node in tree.body if isinstance(node, ast.ClassDef) for item in node.body
              if isinstance(item, ast.FunctionDef)]
    found = {}
    for node in tests:
        if not node.name.startswith("test_"):
            continue
        body = text(ast.Module(body=node.body, type_ignores=[]))
        modes = "S_IMODE(" in body or ".chmod(" in body or any("%s(" % name in body for name in helpers)
        skips = [d for d in node.decorator_list if windows_skip(d) or (isinstance(d, ast.Name) and d.id in named)]
        found[node.name] = (modes, len(skips))
    return found


def test_each_test_of_posix_file_modes_is_skipped_on_windows_once():
    # Windows has no POSIX modes (os.chmod sets only the read-only flag there), so a test that reads or sets them
    # carries the skip, and once: a second copy is noise that hides which test lost its own. An early warning on this
    # machine; the Windows lane (unit tests on windows-latest) is the guard that runs them.
    import inspect
    import sys
    these = {test_each_test_of_posix_file_modes_is_skipped_on_windows_once.__name__,
             test_the_windows_skip_check_reads_every_form_of_mode_and_of_skip.__name__}   # their sample text
    for name, (modes, skips) in _posix_mode_tests_and_their_windows_skips(
            inspect.getsource(sys.modules[__name__])).items():
        if name in these:
            continue
        assert skips <= 1, name
        assert skips == 1 or not modes, name


def test_the_windows_skip_check_reads_every_form_of_mode_and_of_skip():
    found = _posix_mode_tests_and_their_windows_skips('''
import os, stat, sys, pytest
_POSIX = pytest.mark.skipif(os.name == "nt", reason="modes")
def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)
def test_path_chmod(tmp_path):
    (tmp_path / "k").chmod(0o600)
def test_helper(tmp_path):
    assert _mode(tmp_path) == 0o700
@_POSIX
def test_named(tmp_path):
    os.chmod(tmp_path, 0o700)
@pytest.mark.skipif(sys.platform.startswith("win"), reason="modes")
def test_platform(tmp_path):
    os.chmod(tmp_path, 0o700)
class TestModes:
    def test_in_a_class(self, tmp_path):
        os.chmod(tmp_path, 0o700)
def test_no_mode():
    real = os.chmod
''')
    assert found == {"test_path_chmod": (True, 0), "test_helper": (True, 0), "test_named": (True, 1),
                     "test_platform": (True, 1), "test_in_a_class": (True, 0), "test_no_mode": (False, 0)}
