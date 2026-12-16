#!/usr/bin/env python3
"""Read a running deployment's identity so a setup scenario can prove continuity.

Prints one canonical JSON line: health, the sorted vault ids, and the sorted usernames. Two runs
that print the same line describe the same deployment — which is the whole question the setup
matrix asks about re-running setup over existing data.

Deliberately talks to the deployed API rather than to Postgres: that is the surface a user would
notice losing, and it proves the app can still decrypt what the volume holds rather than merely
that rows survived.

The deployment serves HTTPS with the certificate setup generated, so this pins THAT certificate as
the only trust anchor (certs/cert.pem by default) rather than switching verification off. A
scenario that silently started serving a different certificate should fail here, not pass.

``--identity-only`` omits health from the printed line, for the one comparison where including
it would be wrong: a profile transition. Health describes the TOPOLOGY a deployment is running
under — combined serves SFTP from the web container, split from its own — so demanding a
byte-identical health payload across a combined/split change asserts that the topology did not
change, which is the opposite of what those scenarios do. Identity (vaults, users) is what has
to survive; the caller asserts health separately, on its own terms. Health is still READ in this
mode, so a deployment that cannot answer /health still fails here.

``--admin-base=<url>`` reads the usernames from the administration's own address instead (the same
certificate, a sign-in of its own there): a deployment that serves the administration only on demand never
serves /users at the web address, so the list is read where the administration runs while it runs. The
administration asks every sign-in for the password and a code from an authenticator app: an administrator that
holds none sets one up there after the password, as the page does, finishes the sign-in with it, and turns it off
again with one of its recovery codes, so the account is left as it was (sign_in_at_the_administration).

Usage:  deployment_state.py [--identity-only] [--admin-base=<url>] <base-url> <admin-user> <admin-password>
        [cert-path]
Exits non-zero (with the reason on stderr) if the deployment cannot be read.
"""
import base64
import hashlib
import hmac
import json
import os
import ssl
import struct
import sys
import time
import urllib.error
import urllib.request

DEFAULT_CERT = os.path.join("certs", "cert.pem")


def build_context(cert_path):
    ctx = ssl.create_default_context(cafile=cert_path)
    # The generated certificate is self-signed for the server name, so it is its own issuer and
    # carries no CA basic-constraint. Trusting it as an anchor is the point; the hostname check
    # below still has to pass.
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


def call(base, path, ctx, payload=None, token=None, method=None, headers=None):
    req = urllib.request.Request(base + path, method=method or ("POST" if payload is not None else "GET"))
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    for name, value in (headers or {}).items():
        req.add_header(name, value)
    body = json.dumps(payload).encode() if payload is not None else None
    with urllib.request.urlopen(req, body, timeout=30, context=ctx) as resp:
        return json.load(resp)


def totp(secret, at=None):
    """An authenticator app's code for ``secret`` at ``at`` (now by default): RFC 6238, HMAC-SHA1, 6 digits, 30
    seconds, as the vault checks it."""
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    step = int((time.time() if at is None else at) // 30)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return str((struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** 6).zfill(6)


def sign_in_at_the_administration(admin_base, ctx, user, password):
    """A token for ``user`` at the administration's own address. The administration holds the sign-in after the
    password: an account that holds no authenticator sets one up there (the set-up's three requests, as the page
    sends them), which finishes the sign-in, and then turns it off again (its step-up answered with one of the
    set-up's recovery codes), so the account holds none afterwards, as before. One that holds an authenticator is
    asked for its code, which this script does not have: that is a failure (KeyError)."""
    held = call(admin_base, "/auth/login", ctx, {"username": user, "password": password})
    if held.get("access_token"):
        return held["access_token"]
    if not held.get("enrollment_required"):
        raise KeyError("the administration asks for a code of an authenticator the account holds")
    pending = held["pre_auth_token"]
    secret = call(admin_base, "/users/me/second-factor/totp/enroll", ctx, {"current_password": password},
                  token=pending)["secret"]
    codes = call(admin_base, "/users/me/second-factor/totp/confirm", ctx, {"code": totp(secret)},
                 token=pending)["recovery_codes"]
    token = call(admin_base, "/users/me/second-factor/recovery/acknowledge", ctx, {}, token=pending)["access_token"]
    receipt = call(admin_base, "/auth/second-factor/step-up", ctx,
                   {"action": "account.second_factor", "method": "recovery", "code": codes[0]}, token=token)["receipt"]
    call(admin_base, "/users/me/second-factor", ctx, token=token, method="DELETE",
         headers={"X-Second-Factor": receipt})
    return token


def main(argv):
    flags = [a for a in argv[1:] if a.startswith("--")]
    positional = [a for a in argv if not a.startswith("--")]
    identity_only = "--identity-only" in flags
    admin_flags = [a for a in flags if a.startswith("--admin-base=")]
    admin_base = admin_flags[-1].split("=", 1)[1].rstrip("/") if admin_flags else None
    if set(flags) - {"--identity-only"} - set(admin_flags) or admin_base == "" or not 4 <= len(positional) <= 5:
        print(__doc__, file=sys.stderr)
        return 2
    base, user, password = positional[1].rstrip("/"), positional[2], positional[3]
    cert_path = positional[4] if len(positional) == 5 else DEFAULT_CERT
    if not os.path.exists(cert_path):
        print(f"no certificate to trust at {cert_path}; setup should have written one",
              file=sys.stderr)
        return 1
    ctx = build_context(cert_path)
    try:
        health = call(base, "/health", ctx)
        token = call(base, "/auth/login", ctx, {"username": user, "password": password})["access_token"]
        vaults = sorted(v["id"] for v in call(base, "/vaults", ctx, token=token))
        if admin_base:
            admin_token = sign_in_at_the_administration(admin_base, ctx, user, password)
            users = sorted(u["username"] for u in call(admin_base, "/users", ctx, token=admin_token))
        else:
            users = sorted(u["username"] for u in call(base, "/users", ctx, token=token))
    except (urllib.error.URLError, urllib.error.HTTPError, ssl.SSLError, KeyError, ValueError) as exc:
        print(f"could not read the deployment at {base}: {exc}", file=sys.stderr)
        return 1
    # sort_keys so two runs are byte-comparable with plain diff
    state = {"vault_ids": vaults, "users": users}
    if not identity_only:
        state["health"] = health
    print(json.dumps(state, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
