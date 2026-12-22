"""The package @dockvault/crypto in a browser: built here, imported as the module it is, held to the pinned vectors.

It needs Chromium and Node, and no deployment: the page and the module are answered by the test itself, at an address
of this machine, where a browser offers WebCrypto."""
import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from browser_crypto_vectors import READ_PINNED_FORMATS, expected_readings, load_browser_vectors
from crypto_reference_vectors import p384_private_pem

pytestmark = [pytest.mark.ui, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "fixtures" / "crypto"
ADDRESS = "http://localhost:9"

# Every vector of the version-2 formats, opened by the package's public entry points.
_READ_VERSION_2 = """
async ({ direct, teamKey, teamDek, content, envelope }) => {
    const lib = eccLib();
    const subtle = window.crypto.subtle;
    const bytes = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
    const hex = data => Array.from(new Uint8Array(data), b => b.toString(16).padStart(2, '0')).join('');
    const b64 = data => btoa(Array.from(new Uint8Array(data), b => String.fromCharCode(b)).join(''));
    const dekOf = text => subtle.importKey('raw', Uint8Array.from(text.match(/../g), b => parseInt(b, 16)),
        { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const out = {};
    for (const { name, pem, context, wrapped, point } of [...direct, ...teamDek]) {
        const key = await lib.importPrivateKeyPEM(pem, false);
        out[name] = hex(await subtle.exportKey('raw', await lib.unwrapVaultDEK(wrapped, point, key, context)));
    }
    for (const { name, pem, context, wrapped, point } of teamKey) {
        const key = await lib.importPrivateKeyPEM(pem, false);
        const team = await lib.unwrapPrivateKeyFromWrapped(wrapped, point, key, true, context);
        out[name] = b64(await subtle.exportKey('pkcs8', team));
    }
    for (const { name, dek, context, encoded } of content) {
        out[name] = b64(await lib.decryptFile(bytes(encoded), await dekOf(dek), context));
    }
    for (const { name, text, passphrase, registered } of envelope) {
        const pem = await lib.decryptPrivateEnvelope(text, passphrase, registered);
        out[name] = hex(bytes(pem.replace(/-----[A-Z ]+-----|\\s/g, '')));
    }
    return out;
}
"""


def _vectors(folder):
    listed = json.loads((VECTORS / folder / "manifest.json").read_text(encoding="utf-8"))["vectors"]
    return [json.loads((VECTORS / folder / entry["path"]).read_text(encoding="utf-8")) | {"name": entry["path"]}
            for entry in listed]


@pytest.fixture(autouse=True)
def _require_running_container():
    """In place of the suite's own: these tests ask nothing of a deployment."""


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is not installed")
    out = tmp_path_factory.mktemp("crypto")
    subprocess.run([node, str(ROOT / "packages" / "crypto" / "build.mjs")], check=True, timeout=60, cwd=out,
                   env={**os.environ, "DOCKVAULT_PACKAGES_OUT": str(out)})
    return (out / "crypto" / "index.js").read_text(encoding="utf-8")


@pytest.fixture
def package_page(browser, built):
    context = browser.new_context()
    asked = []

    def answer(route):
        url = route.request.url
        asked.append(url)
        if url == f"{ADDRESS}/":
            route.fulfill(content_type="text/html", body="<!doctype html><title>package</title>")
        elif url == f"{ADDRESS}/index.js":
            route.fulfill(content_type="text/javascript", body=built)
        else:
            route.abort()
    context.route("**/*", answer)
    page = context.new_page()
    page.goto(f"{ADDRESS}/")
    page.evaluate("""async () => {
        const built = await import('/index.js');
        window.eccLib = () => new built.ECCCryptoLibrary();
        window.providers = () => built.CryptoProviders.createSet({
            subtle: () => window.crypto.subtle, unavailable: operation => new Error(operation) });
    }""")
    yield page
    more = set(asked) - {f"{ADDRESS}/", f"{ADDRESS}/index.js", f"{ADDRESS}/favicon.ico"}
    assert not more, "the package asked for more than itself"
    context.close()


def test_the_package_reads_the_first_formats_in_a_browser(package_page):
    vectors = load_browser_vectors()
    assert package_page.evaluate(READ_PINNED_FORMATS, vectors) == expected_readings(vectors)


def test_the_package_reads_the_version_2_formats_in_a_browser(package_page):
    given = {"direct": [], "teamKey": [], "teamDek": [], "content": [], "envelope": []}
    expected = {}
    for v in _vectors("direct-wrap-v2"):
        i, e = v["inputs"], v["expected"]
        given["direct"].append({"name": v["name"], "pem": p384_private_pem(i["recipient_private_scalar_hex"]),
                                "context": {"vaultId": i["vault_id"], "recipientUserId": i["recipient_user_id"],
                                            "dekEpoch": i["dek_epoch"]},
                                "wrapped": e["wrapped_dek_b64"], "point": e["ephemeral_public_key_b64"]})
        expected[v["name"]] = i["dek_hex"]
    for v in _vectors("team-wrap-v2"):
        i, e = v["inputs"], v["expected"]
        entry = {"name": v["name"], "point": e["ephemeral_public_key_b64"]}
        if "wrapped_key_b64" in e:
            given["teamKey"].append(entry | {
                "pem": p384_private_pem(i["recipient_private_scalar_hex"]), "wrapped": e["wrapped_key_b64"],
                "context": {"vaultId": i["vault_id"], "recipientUserId": i["recipient_user_id"]}})
            expected[v["name"]] = i["team_private_pkcs8_b64"]
        else:
            given["teamDek"].append(entry | {
                "pem": p384_private_pem(i["team_private_scalar_hex"]), "wrapped": e["wrapped_dek_b64"],
                "context": {"vaultId": i["vault_id"], "dekEpoch": i["dek_epoch"], "teamMode": True}})
            expected[v["name"]] = i["dek_hex"]
    for v in _vectors("zk-content-v2"):
        i = v["inputs"]
        given["content"].append({"name": v["name"], "dek": i["dek_hex"], "encoded": v["encoded_b64"],
                                 "context": {"vaultId": i["vault_id"], "objectId": i["object_id"],
                                             "dekEpoch": i["dek_epoch"]}})
        expected[v["name"]] = v["expected"]["plaintext_b64"]
    envelopes = VECTORS / "private-key-envelope-v2" / "private-key-envelope-v2.json"
    document = json.loads(envelopes.read_text(encoding="utf-8"))
    keys = {key["name"]: key for key in document["keys"]}
    spki = base64.b64encode(bytes.fromhex("3076301006072a8648ce3d020106052b81040022036200"
                                          + "".join(keys["account"]["public_point"]))).decode("ascii")
    registered = f"-----BEGIN PUBLIC KEY-----\n{spki}\n-----END PUBLIC KEY-----"
    # Every case but the one whose key derivation is reserved: no reader has it yet.
    for case in (case for case in document["cases"] if case["kdf_suite"] == "0x0511"):
        given["envelope"].append({"name": case["name"], "text": "".join(case["text"]),
                                  "passphrase": case["passphrase"], "registered": registered})
        expected[case["name"]] = "".join(keys[case["account_key"]]["pkcs8"])
    assert all(given.values()) and len(expected) == sum(len(part) for part in given.values()) >= 16
    assert package_page.evaluate(_READ_VERSION_2, given) == expected


def test_every_provider_passes_its_known_answers_in_a_browser(package_page):
    reports = package_page.evaluate("async () => (await providers().report()).map(r => [r.result, r.family ?? r.name])")
    assert len(reports) >= 6 and {result for result, _ in reports} == {"passed"}, reports
