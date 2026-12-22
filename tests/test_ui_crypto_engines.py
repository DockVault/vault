"""UI: the page's key operations in each browser engine: make an account key, lock and unlock it, share a vault's key.

The page here is an empty one that loads the three crypto files as static/index.html does, integrity values
included; no vault is needed. The engines do not check the same things: one of them (WebKit on Linux) imports a
point that is not on the curve and agrees a key with it, so the page checks every point itself and every engine
gives the same answers here. The self-tests a page runs before its first use of a key must pass in all of them.

Chromium runs everywhere; Firefox and WebKit run where Playwright has them installed.
"""
import functools
import http.server
import re
import threading
from pathlib import Path

import pytest

pytestmark = pytest.mark.ui

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = re.findall(r'<script src="/static/js/(?:crypto_suites|crypto_providers|ecc_crypto)\.js[^>]*></script>',
                     (ROOT / "static" / "index.html").read_text(encoding="utf-8"))

FLOW = r"""async () => {
  const lib = new ECCCryptoLibrary();
  const out = { report: {} };
  const set = CryptoProviders.createSet({ subtle: () => crypto.subtle });
  for (const r of await set.report()) out.report[r.family] = r.result;

  const vaultId = '6f1b2c3d-0000-4000-8000-000000000001';
  const person = async (id) => {
    const pair = await lib.generateKeypair();
    const pem = await lib.exportPublicKeyPEM(pair.publicKey);
    const secret = await lib.exportPrivateKeyPEM(pair.privateKey);
    // Locked with a passphrase, unlocked again, and found to be the account's key.
    const locked = await lib.encryptPrivateKey(secret, 'a passphrase of six words here');
    const opened = await lib.decryptPrivateKey(locked.encrypted, 'a passphrase of six words here', locked.salt,
      locked.iterations);
    return { id, pem, unlocked: opened === secret && await lib.privateKeyMatchesRegisteredPublicKey(opened, pem),
      key: await lib.importPrivateKeyPEM(opened, false) };
  };
  const owner = await person('6f1b2c3d-0000-4000-8000-0000000000aa');
  const member = await person('6f1b2c3d-0000-4000-8000-0000000000bb');
  out.unlocked = [owner.unlocked, member.unlocked];
  out.anothers_key = await lib.privateKeyMatchesRegisteredPublicKey(
    await lib.exportPrivateKeyPEM((await lib.generateKeypair()).privateKey), owner.pem);

  const dek = await lib.generateVaultDEK();
  const check = await lib.dekCheck(dek, vaultId, 1);
  const contextOf = p => ({ vaultId, recipientUserId: p.id, dekEpoch: 1 });
  const share = async p => lib.wrapVaultDEKV2(dek, await lib.importPublicKeyPEM(p.pem), contextOf(p));
  const open = async (wrap, p) => lib.dekCheck(
    await lib.unwrapVaultDEK(wrap.wrappedDEK, wrap.ephemeralPublicKey, p.key, contextOf(p)), vaultId, 1);
  const forMember = await share(member);
  out.owner_opens = (await open(await share(owner), owner)) === check;
  out.member_opens = (await open(forMember, member)) === check;

  const refusal = async (fn) => {
    try { await fn(); return 'accepted'; } catch (e) { return e.code || String(e); }
  };
  const bytes = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  const b64 = raw => btoa(String.fromCharCode(...raw));
  const changed = (raw, at) => { const o = raw.slice(); o[at] ^= 1; return o; };
  out.owner_opens_the_members = await refusal(() => open(forMember, owner));
  // A recipient's key, then a wrap's one-time point, that is no point of the curve.
  const der = bytes(member.pem.replace(/-----[^-]+-----|\s/g, ''));
  out.recipient_off_the_curve = await refusal(() => lib.importPublicKeyPEM(
    '-----BEGIN PUBLIC KEY-----\n' + b64(changed(der, der.length - 1)) + '\n-----END PUBLIC KEY-----'));
  const point = bytes(forMember.ephemeralPublicKey);
  out.one_time_point_off_the_curve = await refusal(() => open(
    { wrappedDEK: forMember.wrappedDEK, ephemeralPublicKey: b64(changed(point, 96)) }, member));

  // The same vault shared with a team: the team's key sealed to a member, the vault's key to the team.
  const team = await lib.generateKeypair();
  const teamPem = await lib.exportPublicKeyPEM(team.publicKey);
  const priv = await lib.wrapTeamPrivateKeyV2(team.privateKey, await lib.importPublicKeyPEM(member.pem),
    { vaultId, recipientUserId: member.id });
  const teamDek = await lib.wrapTeamDEKV2(dek, await lib.importPublicKeyPEM(teamPem), { vaultId, dekEpoch: 1 });
  const got = await lib.unwrapTeamPrivateKeyWithCheck(priv.wrappedKey, priv.ephemeralPublicKey, member.key,
    { vaultId, recipientUserId: member.id }, teamPem);
  out.team_key_is_the_teams = got.matchesPublic;
  out.member_opens_by_team = await lib.dekCheck(await lib.unwrapVaultDEK(teamDek.wrappedDEK,
    teamDek.ephemeralPublicKey, got.privateKey, { vaultId, dekEpoch: 1, teamMode: true }), vaultId, 1) === check;
  return out;
}"""


class _Page(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            return super().do_GET()
        body = f"<!doctype html><html><head><title>keys</title></head><body>{''.join(SCRIPTS)}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def address():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(_Page, directory=str(ROOT)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("engine", ["chromium", "firefox", "webkit"])
def test_keys_are_made_unlocked_and_shared_in_every_engine(playwright, address, engine):
    """(mutation: drop checkPoint from publicFromRaw or checkSpki from publicFromSpki -> red in WebKit, where the
    self-test then finds a point off the curve accepted.)"""
    assert len(SCRIPTS) == 3
    kind = getattr(playwright, engine)
    if engine != "chromium" and not Path(kind.executable_path).exists():
        pytest.skip(f"Playwright's {engine} is not installed here")
    browser = kind.launch()
    try:
        page = browser.new_page()
        failed = []
        page.on("pageerror", lambda e: failed.append(str(e)))
        page.goto(address)
        out = page.evaluate(FLOW)
    finally:
        browser.close()
    assert failed == []
    assert out == {
        "report": {f: "passed" for f in ("kem", "kdf", "mac", "aead", "key-wrap", "hash")},
        "unlocked": [True, True],
        "anothers_key": False,
        "owner_opens": True,
        "member_opens": True,
        "owner_opens_the_members": "WRAP_FAILED",
        "recipient_off_the_curve": "KEY_UNUSABLE",
        "one_time_point_off_the_curve": "WRAP_INVALID",
        "team_key_is_the_teams": True,
        "member_opens_by_team": True,
    }
