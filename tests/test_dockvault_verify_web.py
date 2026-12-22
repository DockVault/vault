"""`dockvault.py verify-web`: the web files a vault serves, against the signed list of its release.

The signature check is written out in the tool (the standard library has none, and the vault's image is what is being
judged), so it is held against published vectors, against a release's own list and signature, against another
implementation (cryptography) on random keys, and against crafted signatures. The command runs against a small server
of the test's own, which plays the vault and the release page.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import importlib.util
import ipaddress
import json
import secrets
import ssl
import subprocess
import sys
import threading
import time
import tracemalloc
import types
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.x509.oid import NameOID

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("dockvault_verify_web_under_test", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = dv
_spec.loader.exec_module(dv)

PUBLISHED = ROOT / "tests" / "fixtures" / "web-files-list" / "dockvault-v0.40.0-webfiles.json"
P, N, G = dv._P384_P, dv._P384_N, dv._P384_G
_RAW_OK = b"HTTP/1.1 200 OK\r\n"


def _spki(point):
    return dv._P384_SPKI_HEAD + point[0].to_bytes(48, "big") + point[1].to_bytes(48, "big")


def _times(k, point):
    """k * point, by doubling and adding with the tool's own addition."""
    total = None
    for bit in bin(k)[2:]:
        total = dv._p384_add(total, total)
        if bit == "1":
            total = dv._p384_add(total, point)
    return total


def _raw(r, s):
    return r.to_bytes(48, "big") + s.to_bytes(48, "big")


# --- the signature -------------------------------------------------------------------------------------------------

# RFC 6979, appendix A.2.6: ECDSA on P-384 with SHA-384.
RFC_KEY = _spki((0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13,
                 0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720))
RFC_SIGNATURES = {
    b"sample": _raw(0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46,
                    0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8),
    b"test": _raw(0x8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB,
                  0xDDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5),
}


@pytest.mark.parametrize("message", sorted(RFC_SIGNATURES))
def test_the_published_vectors_hold(message):
    signature = RFC_SIGNATURES[message]
    assert dv.es384_verify(RFC_KEY, signature, message) is True
    assert dv.es384_verify(RFC_KEY, signature, message + b" ") is False
    for changed in (0, 47, 48, 95):
        other = bytearray(signature)
        other[changed] ^= 1
        assert dv.es384_verify(RFC_KEY, bytes(other), message) is False, changed


def test_the_curve_is_p384():
    x, y = G
    assert (y * y - (x ** 3 - 3 * x + dv._P384_B)) % P == 0
    assert _times(N, G) is None and _times(N - 1, G) == (x, P - y)
    # The same point another implementation gives for a private key.
    numbers = ec.derive_private_key(0x1234567890ABCDEF, ec.SECP384R1()).public_key().public_numbers()
    assert _times(0x1234567890ABCDEF, G) == (numbers.x, numbers.y)


def _signed(private, data):
    r, s = decode_dss_signature(private.sign(data, ec.ECDSA(hashes.SHA384())))
    return _raw(r, s)


def _public(private):
    return private.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)


def test_it_agrees_with_another_implementation_on_random_keys():
    for _ in range(12):
        private, data = ec.generate_private_key(ec.SECP384R1()), secrets.token_bytes(200)
        signature = _signed(private, data)
        assert dv.es384_verify(_public(private), signature, data) is True
        assert dv.es384_verify(_public(private), signature, data[:-1]) is False
        assert dv.es384_verify(_public(ec.generate_private_key(ec.SECP384R1())), signature, data) is False
        r, s = int.from_bytes(signature[:48], "big"), int.from_bytes(signature[48:], "big")
        # ECDSA holds for n - s as well: accepted here as it is everywhere, and it signs nothing new.
        assert dv.es384_verify(_public(private), _raw(r, N - s), data) is True


@pytest.mark.parametrize("r, s", [(0, 1), (1, 0), (0, 0), (N, 1), (1, N), (N, N), (2 ** 384 - 1, 1), (1, 2 ** 384 - 1)])
def test_a_number_outside_the_curves_order_is_refused(r, s):
    assert dv.es384_verify(RFC_KEY, _raw(r, s), b"sample") is False


def test_a_number_that_is_right_modulo_the_order_but_too_large_is_refused():
    """The same s written as s + n still fits 48 bytes for a small s, and only the range check tells them apart."""
    data = b"written twice"
    digest = int.from_bytes(hashlib.sha384(data).digest(), "big")
    k, s = 7, 5
    r = _times(k, G)[0] % N
    secret = (s * k - digest) * pow(r, N - 2, N) % N
    key = _spki(_times(secret, G))
    assert dv.es384_verify(key, _raw(r, s), data) is True
    assert s + N < 2 ** 384
    assert dv.es384_verify(key, _raw(r, s + N), data) is False


def test_a_point_whose_x_is_larger_than_the_order_is_taken_modulo_the_order():
    """The curve's x go up to p, and r only up to n, which is smaller: for the few x between the two, r is x - n. No
    signature made by chance has one, so this one is made backwards, from the point to the key."""
    data = b"between n and p"
    digest = int.from_bytes(hashlib.sha384(data).digest(), "big") % N
    for x in range(N + 1, N + 100):
        square = (x ** 3 - 3 * x + dv._P384_B) % P
        y = pow(square, (P + 1) // 4, P)
        if y * y % P == square:
            break
    assert N < x < P and y * y % P == square
    r, s = x - N, 12345
    # s * k * G = digest * G + r * key, where k * G is the point (x, y).
    key = _times(pow(r, N - 2, N), dv._p384_add(_times(s, (x, y)), _times(-digest % N, G)))
    ec.EllipticCurvePublicNumbers(*key, ec.SECP384R1()).public_key().verify(
        encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA384()))        # another implementation takes it
    assert dv.es384_verify(_spki(key), _raw(r, s), data) is True


def test_a_sum_at_infinity_is_refused():
    """u1 * G + u2 * key is the point at infinity when the key's secret is -digest / r: it has no x to compare."""
    data = b"nowhere"
    digest, r = int.from_bytes(hashlib.sha384(data).digest(), "big"), 3
    key = _spki(_times(-digest * pow(r, N - 2, N) % N, G))
    assert dv.es384_verify(key, _raw(r, 9), data) is False


def test_both_halves_may_meet_in_the_same_point():
    """With the key G itself, and u1 equal to u2, the two halves are one point: that is a doubling, not an addition."""
    data = b"one point"
    digest = int.from_bytes(hashlib.sha384(data).digest(), "big") % N
    k = 11
    r = _times(k, G)[0] % N
    s = (digest + r) * pow(k, N - 2, N) % N           # signed with the private key 1
    assert dv.es384_verify(_spki(G), _raw(r, s), data) is True
    double = dv._p384_add(G, G)
    assert double == _times(2, G) and dv._p384_add(double, G) == _times(3, G)


@pytest.mark.parametrize("length", [0, 95, 97, 104])
def test_a_signature_of_another_length_is_refused(length):
    assert dv.es384_verify(RFC_KEY, (RFC_SIGNATURES[b"sample"] + bytes(8))[:length], b"sample") is False


def test_a_signature_with_a_zero_too_many_is_refused():
    """The number is the same with a zero before it, so only its length says that this is another writing of it."""
    signature = RFC_SIGNATURES[b"sample"]
    assert dv.es384_verify(RFC_KEY, signature[:48] + b"\0" + signature[48:], b"sample") is False


def test_a_key_that_is_no_point_of_the_curve_is_refused():
    x, y = G
    for bad in (_spki((x, y + 1)), _spki((x + P if x + P < 2 ** 384 else P, y)), _spki((0, 0)), _spki(G)[:-1],
                _spki(G) + b"\0", b"\0" + _spki(G)[1:], b"",
                ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)):
        with pytest.raises(ValueError):
            dv.es384_verify(bad, RFC_SIGNATURES[b"sample"], b"sample")


def test_the_key_in_the_tool_is_the_release_key():
    release_key = json.loads((ROOT / "security" / "web-files-keys.json").read_text(encoding="ascii"))[0]
    assert dv.RELEASE_KEY_SPKI == release_key["spki"]
    assert hashlib.sha256(base64.b64decode(dv.RELEASE_KEY_SPKI)).hexdigest() == release_key["keyid"]


def test_a_published_list_holds_and_a_changed_one_does_not():
    raw, signature = PUBLISHED.read_bytes(), Path(str(PUBLISHED) + ".sig").read_bytes()
    assert dv.check_web_list_signature(raw, signature).startswith("1434e9b470fd")
    version, files, routes = dv.read_web_list(raw)
    assert version == "0.40.0" and len(files) == 95
    assert routes["/"] == "/static/index.html" and "/l/*" in routes
    with pytest.raises(dv.WebCheckStopped) as stopped:
        dv.check_web_list_signature(raw.replace(b'"size": 42856', b'"size": 42857'), signature)
    assert stopped.value.outcome == "signature"


def _entry(private, data, **changes):
    return dict({"alg": "ES384", "keyid": hashlib.sha256(_public(private)).hexdigest(),
                 "sig": base64.b64encode(_signed(private, data)).decode()}, **changes)


def test_only_the_release_keys_signature_counts():
    data = b"{}\n"
    ours, other = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1())
    spki = base64.b64encode(_public(ours)).decode()

    def accepted(doc):
        try:
            return bool(dv.check_web_list_signature(data, json.dumps(doc).encode(), spki))
        except dv.WebCheckStopped as stopped:
            assert stopped.outcome == "signature"
            return False
    good = _entry(ours, data)
    assert accepted(good) and accepted({"signatures": [_entry(other, data), good]})
    assert not accepted(_entry(other, data))
    # Another key's signature under the release key's id, and the release key's over something else.
    assert not accepted(_entry(other, data, keyid=good["keyid"]))
    assert not accepted(_entry(ours, b"{}"))
    assert not accepted(dict(good, alg="none")) and not accepted(dict(good, alg="ES256"))
    for broken in ({}, [], "x", {"signatures": []}, {"signatures": [good] * 9}, dict(good, sig="%%"),
                   dict(good, sig=None), {"alg": "ES384"}):
        assert not accepted(broken), broken


# --- the list ------------------------------------------------------------------------------------------------------

def _list(served, version="0.40.0", **changes):
    doc = {
        "format": "dockvault-verify/1", "version": version,
        "files": {path: {"kind": "x", "sha384": base64.b64encode(hashlib.sha384(data).digest()).decode(),
                         "size": len(data)} for path, data in served.items()},
        "routes": {"/": "/static/index.html", "/l/*": "/static/note.html"},
    }
    doc.update(changes)
    return json.dumps(doc, indent=2).encode()


FILES = {"/static/index.html": b"<!doctype html><title>Vault</title>\n", "/static/note.html": b"<!doctype html>\n",
         "/static/js/app.js": b"console.log('vault');\n" * 400, "/static/js/empty.js": b""}


@pytest.mark.parametrize("raw", [
    b"", b"[]", b"{", b"\xff", _list(FILES, version="0.40"), _list(FILES, version=40), _list({}),
    _list(FILES, routes={"/": "/static/gone.html"}), _list(FILES, routes={"//evil.example/": "/static/index.html"}),
    _list(FILES, routes={"/a b": "/static/index.html"}), _list({"/etc/passwd": b"x"}), _list({"/static/a?b": b"x"}),
    _list(FILES, files={"/static/index.html": {"sha384": "x", "size": 1}}),
    _list(FILES, files={"/static/index.html": {"sha384": "A" * 64, "size": "1"}}),
    _list(FILES, files={"/static/index.html": {"sha384": "A" * 64, "size": -1}}),
    _list(FILES, files={"/static/index.html": {"sha384": "A" * 64, "size": 10 ** 12}}),
], ids=lambda raw: raw[:20].decode("latin-1") + "..%d" % len(raw))
def test_a_file_that_is_no_release_list_is_refused(raw):
    with pytest.raises(dv.WebCheckStopped) as stopped:
        dv.read_web_list(raw)
    assert stopped.value.outcome == "list" and "not a release's list" in str(stopped.value)


def test_a_list_in_a_later_form_asks_for_a_later_tool():
    with pytest.raises(dv.WebCheckStopped, match="does not know .dockvault-verify/2.*or a later one") as stopped:
        dv.read_web_list(_list(FILES, format="dockvault-verify/2"))
    assert stopped.value.outcome == "list"


# --- the address ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("typed, taken", [
    ("vault.example.com", "https://vault.example.com"), ("https://vault.example.com/", "https://vault.example.com"),
    (" https://vault.example.com:8443 ", "https://vault.example.com:8443"), ("http://127.0.0.1:8000",
                                                                             "http://127.0.0.1:8000"),
    ("https://[::1]:8443", "https://[::1]:8443"),
])
def test_an_address_is_taken_as_people_type_it(typed, taken):
    assert dv.web_check_address(typed) == taken


@pytest.mark.parametrize("typed, words", [
    ("", "such as https"), (None, "such as https"), ("ftp://vault.example.com", "such as https"),
    ("https://", "such as https"), ("https://vault.example.com:99999", "such as https"),
    ("https://vault example.com", "such as https"), ("https://vault.example.com\\@evil.example", "such as https"),
    ("https://me:secret@vault.example.com", "without a user name or a password"),
    ("https://vault.example.com/l/token", "without a path"), ("https://vault.example.com?x=1", "without a path"),
])
def test_an_address_that_is_none_is_refused_in_words(typed, words):
    with pytest.raises(ValueError, match=words) as refused:
        dv.web_check_address(typed)
    assert "secret" not in str(refused.value)


# --- the command ---------------------------------------------------------------------------------------------------

# A test whose check does not end by itself ends when the vault stops, and fails for the time that took.
DRIPS_FOR, ENDS_WITHIN = 45, 20
DRIPS = {
    "a body": _RAW_OK + b"Content-Length: 9000\r\n\r\n", "a header": _RAW_OK + b"X-Wait: ",
    "the length of a chunk": _RAW_OK + b"Transfer-Encoding: chunked\r\n\r\n", "a row of 100 Continue": b"",
}


class _Raw:
    """An answer written as it is, with no HTTP of the server's own. With a `drop`, that follows for ever, piece after
    piece, each well within the time one piece may take."""

    def __init__(self, start, drop=b""):
        self.start, self.drop = start, drop


class _Vault:
    """A small server that plays the vault: /version, the files, and the addresses that serve a page. `answers` puts
    another answer in the place of one: (status, headers, body), a _Raw, or a function of how often it was asked."""

    def __init__(self, files=FILES, version="0.40.0"):
        self.files, self.version, self.answers, self.asked = dict(files), version, {}, []
        self.closed = threading.Event()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.asked.append((self.path, dict(self.headers.items())))
                answer = outer.answer(self.path)
                if isinstance(answer, _Raw):
                    return outer.write(self.wfile, answer)
                status, headers, body = answer
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                if "Content-Length" not in headers:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.address = "http://127.0.0.1:%d" % self.port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def answer(self, path):
        if path in self.answers:
            given = self.answers[path]
            return given(sum(1 for asked, _headers in self.asked if asked == path)) if callable(given) else given
        if path == "/version":
            return 200, {}, json.dumps({"version": self.version, "name": "DockVault"}).encode()
        path = {"/": "/static/index.html"}.get(path, path)
        path = "/static/note.html" if path.startswith("/l/") else path
        return (200, {}, self.files[path]) if path in self.files else (404, {}, b"{}")

    def write(self, wire, answer):
        wire.write(answer.start)
        ends = time.monotonic() + DRIPS_FOR
        try:
            while answer.drop and time.monotonic() < ends and not self.closed.wait(0.05):
                wire.write(answer.drop)
        except OSError:
            pass            # whoever asked is gone

    def close(self):
        self.closed.set()
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def vault():
    server = _Vault()
    yield server
    server.close()


@pytest.fixture
def release(vault, monkeypatch, tmp_path):
    """A release of the test's own: its key in the tool's place, its list on the "release page" and in a file."""
    private = ec.generate_private_key(ec.SECP384R1())
    monkeypatch.setattr(dv, "RELEASE_KEY_SPKI", base64.b64encode(_public(private)).decode())
    page = _Vault({})
    monkeypatch.setattr(dv, "WEB_LIST_URL", page.address + "/v%s/dockvault-v%s-webfiles.json")

    def publish(raw, signature=None, version="0.40.0"):
        signature = json.dumps(_entry(private, raw)).encode() if signature is None else signature
        path = "/v%s/dockvault-v%s-webfiles.json" % (version, version)
        page.answers.update({path: (200, {}, raw), path + ".sig": (200, {}, signature)})
        listed = tmp_path / ("dockvault-v%s-webfiles.json" % version)
        listed.write_bytes(raw)
        Path(str(listed) + ".sig").write_bytes(signature)
        return listed
    publish.page, publish.private = page, private
    publish(_list(FILES))
    yield publish
    page.close()


def _run(capsys, tmp_path, *args):
    """(exit status, what it printed) of `dockvault.py verify-web`, run in an empty folder with no .env."""
    parsed = dv.build_parser().parse_args(["verify-web", *args])
    tool = dv.DockVault(root=str(tmp_path), pal=dv.Palette(False))
    try:
        tool.verify_web(parsed)
        status = 0
    except SystemExit as ended:
        status = ended.code
    return status, " ".join(capsys.readouterr().out.split())


def test_a_vault_that_serves_what_was_released(vault, release, capsys, tmp_path):
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 0, said
    assert "says it runs DockVault 0.40.0" in said and "signed with the release key" in said
    assert "As released: every web file is DockVault 0.40.0's." in said
    assert "does not say that 0.40.0 is the newest release" in said
    asked = {path for path, _headers in vault.asked}
    assert asked == {"/version", "/", "/l/verify-web", *FILES}, "every file, and each address that serves one"


def test_no_cookie_and_no_token_is_ever_sent(vault, release, capsys, tmp_path):
    vault.answers["/version"] = (200, {"Set-Cookie": "session=abc; Path=/"}, b'{"version": "0.40.0"}')
    assert _run(capsys, tmp_path, vault.address)[0] == 0
    for path, headers in vault.asked + release.page.asked:
        names = {name.lower() for name in headers}
        assert not names & {"cookie", "authorization", "proxy-authorization", "x-dv-session"}, path
        assert headers["User-Agent"] == "dockvault-tool"


def test_a_changed_a_missing_and_a_longer_file_are_named(vault, release, capsys, tmp_path):
    vault.files["/static/js/app.js"] = FILES["/static/js/app.js"].replace(b"vault", b"tluav", 1)
    vault.files["/static/js/empty.js"] = b"x"
    del vault.files["/static/note.html"]
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 3
    assert "/static/js/app.js: other content of the same size" in said
    assert "/static/js/empty.js: longer than the 0 bytes released" in said
    assert "/static/note.html: not served: the server answered with status 404" in said
    assert "NOT as released: 4 of 6 addresses" in said and "type no password and no passphrase" in said
    assert "As released:" not in said and "/static/index.html:" not in said


def test_a_page_changed_only_at_the_address_people_open_is_found(vault, release, capsys, tmp_path):
    """The file under /static/ is the release's; what "/" answers is not."""
    vault.answers["/"] = (200, {}, FILES["/static/index.html"].replace(b"Vault", b"vault"))
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 3 and "/: other content of the same size" in said and "1 of 6" in said


def test_a_wrong_signature_ends_it_before_any_file_is_asked_for(vault, release, capsys, tmp_path):
    other = ec.generate_private_key(ec.SECP384R1())
    raw = _list(FILES)
    for signature, words in ((json.dumps(_entry(release.private, raw + b" ")).encode(), "is not one over this list"),
                             (json.dumps(_entry(other, raw)).encode(), "not signed with DockVault's release key"),
                             (b"<html>", "not one a release publishes")):
        vault.asked.clear()
        release(raw, signature)
        status, said = _run(capsys, tmp_path, vault.address)
        assert status == 4, said
        assert "signature does not hold. Nothing was compared." in said and words in said
        assert {path for path, _headers in vault.asked} == {"/version"}


def test_a_list_that_is_wrong_and_unsigned_is_refused_for_its_signature(vault, release, capsys, tmp_path):
    """The signature comes first: nothing of a list it does not hold for is read, whatever the list says."""
    release(b"not a list", b"{}")
    assert _run(capsys, tmp_path, vault.address)[0] == 4
    release(b"not a list")
    assert _run(capsys, tmp_path, vault.address)[0] == 6


@pytest.mark.parametrize("version, words", [
    ("0.41.0", "published no release 0.41.0 with a signed list"), ("0.38.2", "0.39.1 is the first release"),
    ("0.40.0-dev", "says it runs version 0.40.0-dev"), ("unknown", "a build of your own"),
    ("0.40.0/../../../x", "a build of your own"), ("", "(empty)"),
])
def test_a_build_of_ones_own_is_not_a_published_release(vault, release, capsys, tmp_path, version, words):
    vault.version = version
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 5 and "Not a published release. Nothing was compared." in said and words in said
    assert all("/v0.4" in path for path, _headers in release.page.asked), "no other address is asked for a list"


def test_a_list_that_cannot_be_fetched(vault, release, monkeypatch, capsys, tmp_path):
    path = "/v0.40.0/dockvault-v0.40.0-webfiles.json"
    release.page.answers[path + ".sig"] = (404, {}, b"")
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 6 and "status 404" in said, "a list without its signature is no build of one's own"
    release.page.answers[path] = (503, {}, b"")
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 6 and "status 503" in said
    monkeypatch.setattr(dv, "WEB_LIST_MAX_BYTES", 10)
    release(_list(FILES))
    assert _run(capsys, tmp_path, vault.address)[0] == 6
    release.page.close()
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 6 and "No list to compare with." in said and "--list" in said


def test_the_release_page_is_followed_over_https_only(release, monkeypatch):
    """GitHub answers a release's file from another host. One that leaves HTTPS is not followed."""
    release.page.answers["/v0.40.0/dockvault-v0.40.0-webfiles.json"] = (
        302, {"Location": release.page.address + "/elsewhere"}, b"")
    with pytest.raises(dv.WebCheckStopped, match="status 302"):
        dv.fetch_web_list("0.40.0", time.monotonic() + 60)
    assert "/elsewhere" not in {path for path, _headers in release.page.asked}


def test_with_a_list_from_a_file_only_the_vault_is_asked(vault, release, capsys, tmp_path):
    listed = release(_list(FILES))
    status, said = _run(capsys, tmp_path, vault.address, "--list", str(listed))
    assert status == 0, said
    assert release.page.asked == []
    moved = tmp_path / "other.sig"
    Path(str(listed) + ".sig").rename(moved)
    status, said = _run(capsys, tmp_path, vault.address, "--list", str(listed))
    assert status == 6 and "webfiles.json.sig cannot be read" in said
    assert _run(capsys, tmp_path, vault.address, "--list", str(listed), "--signature", str(moved))[0] == 0
    assert _run(capsys, tmp_path, vault.address, "--signature", str(moved))[0] == 2


def test_another_releases_list_is_no_verdict(vault, release, capsys, tmp_path):
    listed = release(_list(FILES, version="0.39.1"), version="0.39.1")
    status, said = _run(capsys, tmp_path, vault.address, "--list", str(listed))
    assert status == 6 and "says it runs DockVault 0.40.0, and this list is 0.39.1's" in said


def test_a_vault_that_is_not_there_or_is_none(vault, release, capsys, tmp_path):
    for answer, words in (((302, {"Location": "https://login.example.com/\x1b[2J"}, b""),
                           "sends this check on to https://login.example.com/"),
                          ((200, {}, b"<html>"), "not as a vault does"), ((200, {}, b"[]"), "not as a vault does"),
                          ((404, {}, b""), "status 404")):
        vault.answers["/version"] = answer
        status, said = _run(capsys, tmp_path, vault.address)
        assert status == 7 and words in said and "\x1b" not in said, said
    vault.close()
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 7 and "does not answer" in said and "The vault could not be checked." in said
    assert _run(capsys, tmp_path, "https://vault.example.com/path")[0] == 2


def test_a_redirect_of_a_file_is_not_followed(vault, release, capsys, tmp_path):
    vault.answers["/static/js/app.js"] = (302, {"Location": "/static/js/kept.js"}, b"")
    vault.files["/static/js/kept.js"] = FILES["/static/js/app.js"]
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 3 and "/static/js/app.js: not served: the server answered with status 302" in said


def test_a_busy_vault_is_asked_once_more_and_then_gives_no_verdict(vault, release, capsys, tmp_path):
    whole = (200, {}, FILES["/static/js/app.js"])
    vault.answers["/static/js/app.js"] = lambda times: (429, {}, b"") if times == 1 else whole
    assert _run(capsys, tmp_path, vault.address)[0] == 0
    vault.answers["/static/js/app.js"] = lambda times: (429, {}, b"")
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 7 and "/static/js/app.js: the server answered with status 429" in said
    assert "1 of 6 addresses could not be read, so there is no verdict" in said and "NOT as released" not in said


def test_an_answer_that_breaks_off_is_no_difference(vault, release, capsys, tmp_path):
    body = FILES["/static/js/app.js"]
    vault.answers["/static/js/app.js"] = (200, {"Content-Length": str(len(body))}, body[:100])
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 7 and "stopped before its end" in said, said


def test_a_difference_counts_more_than_a_file_that_could_not_be_read(vault, release, capsys, tmp_path):
    vault.answers["/static/js/app.js"] = (500, {}, b"")
    vault.files["/static/note.html"] = b"changed"
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 3 and "Could not be read:" in said and "Differs from the release:" in said


def test_a_proxy_that_compresses_anyway_is_read_and_a_bomb_is_not_unpacked(vault, release, capsys, tmp_path):
    packed = {"Content-Encoding": "gzip"}
    vault.answers["/static/js/app.js"] = (200, packed, gzip.compress(FILES["/static/js/app.js"]))
    assert _run(capsys, tmp_path, vault.address)[0] == 0
    vault.answers["/static/js/app.js"] = (200, packed, gzip.compress(FILES["/static/js/app.js"] + b"x"))
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 3 and "longer than the" in said
    vault.answers["/static/js/app.js"] = (200, packed, b"no gzip")
    assert _run(capsys, tmp_path, vault.address)[0] == 3
    vault.answers["/static/js/app.js"] = (200, {"Content-Encoding": "br"}, b"?")
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 7 and "compressed (br)" in said


def test_bytes_behind_a_compressed_file_are_no_part_of_the_release(vault, release, capsys, tmp_path):
    """A second compressed file behind the first, or anything else: this tool reads the first only, and another reader
    may take both. A compressed file that has no end is not the released one either."""
    whole, path = gzip.compress(FILES["/static/js/app.js"]), "/static/js/app.js"
    for body, words in ((whole + gzip.compress(b"changed"), "more follows its compressed form"),
                        (whole + b"changed", "more follows its compressed form"),
                        (whole[:-8], "its compressed form has no end")):
        vault.answers[path] = (200, {"Content-Encoding": "gzip"}, body)
        status, said = _run(capsys, tmp_path, vault.address)
        assert status == 3 and "%s: %s" % (path, words) in said, said
    vault.answers["/static/js/empty.js"] = (200, {"Content-Encoding": "gzip"}, gzip.compress(b""))
    vault.answers[path] = (200, {"Content-Encoding": "gzip"}, whole)
    assert _run(capsys, tmp_path, vault.address)[0] == 0


def test_a_small_answer_that_unpacks_to_a_large_one_takes_no_memory(vault):
    bomb = gzip.compress(bytes(32 * 1024 * 1024))
    size = len(bomb)        # so that all of it is read
    vault.answers["/static/js/app.js"] = (200, {"Content-Encoding": "gzip"}, bomb)
    tracemalloc.start()
    try:
        state, why = dv.check_web_file(dv._web_opener(), vault.address + "/static/js/app.js", "A" * 64, size,
                                       time.monotonic() + 60)
        most = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert state == "differs" and "longer than the" in why
    assert most < 8 * 1024 * 1024, most


def test_the_first_release_with_a_list_can_be_checked(vault, release, capsys, tmp_path):
    vault.version = "0.39.1"
    release(_list(FILES, version="0.39.1"), version="0.39.1")
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 0 and "every web file is DockVault 0.39.1's" in said, said


def test_nothing_the_vault_says_of_itself_acts_on_the_terminal(vault, release, capsys, tmp_path):
    vault.version = "9.9\x1b[2J\x07 of mine"
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 5 and "version 9.9 of mine," in said
    assert "\x1b" not in said and "\x07" not in said
    vault.version = "0.40.0"
    vault.answers["/static/js/app.js"] = (200, {"Content-Encoding": "x\x1b[2J\x07y"}, b"?")
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 7 and "compressed (xy)" in said
    assert "\x1b" not in said and "\x07" not in said


UNREADABLE = {
    "a length in a digit that is no number": _RAW_OK + b"Content-Length: \xb2\r\n\r\n{}",
    "a length that is a word": _RAW_OK + b"Content-Length: many\r\n\r\n{}",
    "a redirect to no address": b"HTTP/1.1 302 Found\r\nLocation: http://[\r\nContent-Length: 0\r\n\r\n",
    "a type that is no text in the encoding it names": (
        _RAW_OK + b"Content-Type: multipart/mixed; boundary*=idna''%ff\r\n\r\n{}"),
    "no HTTP": b"\0\r\n\r\n",
    "a chunk of no length": _RAW_OK + b"Transfer-Encoding: chunked\r\n\r\nmany\r\n",
}


@pytest.mark.parametrize("answer", sorted(UNREADABLE))
def test_an_answer_python_fails_to_read_is_one_that_could_not_be_read(vault, release, capsys, tmp_path, answer):
    """Not a traceback, and not the status 1 of a program that broke: the vault chooses what it answers."""
    vault.answers["/static/js/app.js"] = _Raw(UNREADABLE[answer])
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 7 and "/static/js/app.js: the answer could not be read (" in said, said
    vault.answers["/version"] = _Raw(UNREADABLE[answer])
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 7 and "does not answer: the answer could not be read (" in said, said
    page = "/v0.40.0/dockvault-v0.40.0-webfiles.json"
    release.page.answers[page] = _Raw(UNREADABLE[answer])
    del vault.answers["/version"]
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 6 and "could not be fetched: the answer could not be read (" in said, said


@pytest.mark.parametrize("fault", [TypeError, RecursionError, LookupError, AttributeError])
def test_no_fault_of_pythons_own_reading_ends_the_program(fault):
    """Which faults an answer can bring about differs between the Pythons this tool runs on: a Content-Type with
    "boundary*=a; boundary*0=b" is a TypeError in 3.12.3, and is read in 3.14.8."""
    class Opener:
        def open(self, _url, timeout):
            raise fault("inside Python")
    with pytest.raises(OSError, match=r"could not be read \(%s\)" % fault.__name__):
        dv._web_read(Opener(), "https://vault.example.com/", 10, time.monotonic() + 60)


@pytest.mark.parametrize("body", [b"[" * 60000, b'{"version":' * 5000, b'{"version": ' + b"9" * 60000 + b"}"],
                         ids=["brackets", "braces", "digits"])
def test_a_version_nobody_can_read_is_not_a_vaults(vault, release, capsys, tmp_path, body):
    vault.answers["/version"] = (200, {}, body)
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 7 and "not as a vault does" in said


def test_an_answer_nested_too_deep_is_no_version_and_no_signature(vault, monkeypatch):
    """How deep is too deep differs between computers and Pythons, so the fault itself is put in the reader's place."""
    def loads(_text):
        raise RecursionError("maximum recursion depth exceeded")
    monkeypatch.setattr(dv, "json", types.SimpleNamespace(loads=loads))
    with pytest.raises(dv.WebCheckStopped, match="not as a vault does") as stopped:
        dv.vault_release(dv._web_opener(), vault.address, time.monotonic() + 60)
    assert stopped.value.outcome == "vault"
    with pytest.raises(dv.WebCheckStopped, match="not one a release publishes") as stopped:
        dv.check_web_list_signature(b"{}", b"[" * 60000)
    assert stopped.value.outcome == "signature"


# --- the time it takes ---------------------------------------------------------------------------------------------

def test_the_two_limits_in_time_are_what_the_guide_says():
    assert (dv.WEB_CHECK_SECONDS, dv.WEB_CHECK_WAIT) == (300, 15)
    guide = (ROOT / "docs" / "guides" / "hardening.md").read_text(encoding="utf-8")
    assert "It ends by itself after five minutes" in guide


def test_one_silence_is_waited_for_no_longer_than_its_limit():
    class Opener:
        def open(self, _url, timeout):
            raise OSError("asked to wait %d seconds" % timeout)
    with pytest.raises(OSError, match="asked to wait 15 seconds"):
        dv._web_read(Opener(), "https://vault.example.com/", 10, time.monotonic() + 60)


@pytest.mark.parametrize("what", sorted(DRIPS))
@pytest.mark.parametrize("where", ["the version", "the release page", "a file"])
def test_the_check_ends_even_when_an_answer_only_drips(vault, release, monkeypatch, capsys, tmp_path, where, what):
    """Each drop comes well within the time one piece may take, so only the limit of the whole check ends it."""
    monkeypatch.setattr(dv, "WEB_CHECK_SECONDS", 1)
    server, path = {"the version": (vault, "/version"), "a file": (vault, "/static/js/app.js"),
                    "the release page": (release.page, "/v0.40.0/dockvault-v0.40.0-webfiles.json")}[where]
    server.answers[path] = _Raw(DRIPS[what], b"HTTP/1.1 100 Continue\r\n\r\n" if not DRIPS[what] else b"0")
    began = time.monotonic()
    status, said = _run(capsys, tmp_path, vault.address)
    assert time.monotonic() - began < ENDS_WITHIN
    assert status == 7 and "ran out of time" in said, said
    assert "As released:" not in said and "NOT as released" not in said


def test_where_nothing_could_be_read_nothing_is_said_of_the_others(vault, release, capsys, tmp_path):
    vault.answers.update((path, (500, {}, b"")) for path in ("/", "/l/verify-web", *FILES))
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 7 and "6 of 6 addresses could not be read, so there is no verdict. Run" in said
    vault.answers["/"] = (200, {}, FILES["/static/index.html"])
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 7 and "5 of 6 addresses" in said and "; the others serve what was released. Run" in said


def test_a_difference_found_before_the_time_was_over_still_counts(vault, release, monkeypatch, capsys, tmp_path):
    """Otherwise a changed vault would only have to let one more file drip to be taken for one that is slow."""
    monkeypatch.setattr(dv, "WEB_CHECK_SECONDS", 3)
    vault.files["/static/note.html"] = b"changed"
    vault.answers["/static/js/app.js"] = _Raw(DRIPS["a header"], b"0")
    status, said = _run(capsys, tmp_path, vault.address)
    assert status == 3 and "/static/note.html:" in said and "/static/js/app.js: the check ran out of time" in said


def test_the_program_itself_ends_and_what_it_found_is_written_out(vault, release, tmp_path):
    """As a program of its own, into a pipe: a thread still reading must not keep it from ending."""
    vault.answers["/static/js/app.js"] = _Raw(DRIPS["a header"], b"0")
    program = ("import sys; sys.path.insert(0, sys.argv[1]); import dockvault as dv; "
               "dv.WEB_CHECK_SECONDS, dv.RELEASE_KEY_SPKI, dv.WEB_LIST_URL = 3, sys.argv[2], sys.argv[3]; "
               "sys.exit(dv.main(['verify-web', sys.argv[4]]))")
    began = time.monotonic()
    ended = subprocess.run([sys.executable, "-B", "-c", program, str(ROOT), dv.RELEASE_KEY_SPKI, dv.WEB_LIST_URL,
                            vault.address], cwd=tmp_path, capture_output=True, text=True, encoding="utf-8", timeout=90)
    assert time.monotonic() - began < ENDS_WITHIN
    assert ended.returncode == 7 and ended.stderr == "", ended.stderr
    assert "/static/js/app.js: the check ran out of time" in ended.stdout
    assert "1 of 6 addresses could not be read, so there is no verdict" in ended.stdout


def _certificate(folder):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return folder / "cert.pem"


def test_only_the_form_of_a_named_certificate_is_eased_never_whom_to_trust(monkeypatch, tmp_path):
    """Newer Pythons refuse a certificate without the extension that names its key's use, as the ones openssl makes for
    setup are. That check, and only that one, is off where a certificate is named."""
    strict = ssl.VERIFY_X509_STRICT
    made = []

    def context(real=ssl.create_default_context):
        made.append(real())
        made[-1].verify_flags |= strict             # the default from Python 3.13 on
        return made[-1]
    monkeypatch.setattr(ssl, "create_default_context", context)
    dv._web_opener()
    dv._web_opener([str(_certificate(tmp_path))])
    usual, eased = made
    assert usual.verify_flags & strict and eased.verify_flags == usual.verify_flags & ~strict
    for each in made:
        assert each.verify_mode == ssl.CERT_REQUIRED and each.check_hostname


def test_a_vault_with_a_certificate_of_its_own(vault, release, capsys, tmp_path):
    cert = _certificate(tmp_path / "vault")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, tmp_path / "vault" / "key.pem")
    vault.server.socket = context.wrap_socket(vault.server.socket, server_side=True)
    address = "https://127.0.0.1:%d" % vault.port
    status, said = _run(capsys, tmp_path, address)
    assert status == 7 and "does not trust the certificate" in said and "--ca-file" in said
    assert _run(capsys, tmp_path, address, "--ca-file", str(cert))[0] == 0
    # The certificate setup made is trusted for this deployment's own address, and that address is the default.
    home = tmp_path / "home"
    _certificate(home / "certs")
    (home / "certs" / "cert.pem").write_bytes(cert.read_bytes())
    (home / ".env").write_text("SERVER_NAME=127.0.0.1\nWEB_HOST_PORT=%d\n" % vault.port, encoding="utf-8")
    status, said = _run(capsys, home)
    assert status == 0, said
    # Not for another address.
    (home / ".env").write_text("SERVER_NAME=vault.example.com\n", encoding="utf-8")
    assert _run(capsys, home, address)[0] == 7
    # A file that is no certificate is a wrong command line, not a verdict.
    for bad in (tmp_path / "none.pem", home / ".env"):
        status, said = _run(capsys, tmp_path, address, "--ca-file", str(bad))
        assert status == 2 and "cannot be read as a certificate" in said


def test_without_an_address_and_without_a_deployment_it_asks_for_one(release, capsys, tmp_path):
    status, said = _run(capsys, tmp_path)
    assert status == 2 and "give the vault's address" in said


def test_each_way_it_ends_has_a_status_of_its_own():
    """1 is a crash's and 2 a wrong command line's, so a monitor takes neither for a verdict. The help names them."""
    codes = dv.VERIFY_WEB_EXITS
    assert codes == {"released": 0, "differs": 3, "signature": 4, "unpublished": 5, "list": 6, "vault": 7}
    parser = dv.build_parser()
    choices = next(a for a in parser._actions if getattr(a, "choices", None) and "verify-web" in a.choices).choices
    for code in codes.values():
        assert "%d " % code in choices["verify-web"].epilog
    guide = (ROOT / "docs" / "guides" / "hardening.md").read_text(encoding="utf-8")
    assert "verify-web" in guide and all("`%d`" % code in guide for code in codes.values())
