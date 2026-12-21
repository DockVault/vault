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
holds none sets one up there after the password, as the page does, and finishes the sign-in with it
(sign_in_at_the_administration). The account keeps it: while the administration is served on demand the vault
does not let an account it admits turn its authenticator off. So the set-up's secret is written down for the run
(AUTHENTICATOR, outside the repository), and every later sign-in that asks for a code, at either address, is
answered from it with a code of a time step not used before (sign_in).

``--token-only`` prints a token of a sign-in at <base-url> and nothing else, for the shell helpers.

Usage:  deployment_state.py [--identity-only] [--admin-base=<url>] <base-url> <admin-user> <admin-password>
        [cert-path]
        deployment_state.py --token-only <base-url> <admin-user> <admin-password> [cert-path]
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
import tempfile
import time
import urllib.error
import urllib.request

DEFAULT_CERT = os.path.join("certs", "cert.pem")
# The run's own record of the authenticator the administration set up: the account, its secret, and the last time
# step a code was given for (the vault refuses a code of a step it has seen used). In the runner's own folder for the
# job, which it empties; outside a job, in the machine's folder for temporary files.
AUTHENTICATOR = os.environ.get("MATRIX_AUTHENTICATOR") or os.path.join(
    os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), "matrix-authenticator.json")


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


def totp(secret, at=None, step=None):
    """An authenticator app's code for ``secret`` at ``at`` (now by default), or at time step ``step``: RFC 6238,
    HMAC-SHA1, 6 digits, 30 seconds, as the vault checks it."""
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    if step is None:
        step = int((time.time() if at is None else at) // 30)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return str((struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** 6).zfill(6)


def _written_down():
    try:
        with open(AUTHENTICATOR, encoding="utf-8") as held:
            return json.load(held)
    except FileNotFoundError:
        return None


def _write_down(user, secret, step):
    fd = os.open(AUTHENTICATOR, os.O_WRONLY | os.O_CREAT, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as held:
        # The mode above is a new file's only: one already there keeps its own until it is set, before the secret.
        os.chmod(AUTHENTICATOR, 0o600)
        held.truncate(0)
        json.dump({"user": user, "secret": secret, "last_step": step}, held)


def _next_code(user):
    """A code of the authenticator written down for ``user``, of a time step after the last one given: now's, or the
    next one (the vault takes a code one step either side of now); when both are used, it waits for the next step."""
    held = _written_down()
    if not held or held.get("user") != user:
        raise KeyError(f"the vault asks {user} for a code, and no authenticator of {user} was set up in this run")
    now = int(time.time() // 30)
    step = max(now, held["last_step"] + 1)
    if step > now + 1:
        time.sleep((step - 1) * 30 - time.time() + 0.5)
    _write_down(user, held["secret"], step)
    return totp(held["secret"], step=step)


def sign_in(base, ctx, user, password, held=None):
    """A token for ``user`` at ``base`` (``held``: the password's answer there, when already asked); a sign-in that
    asks for a code is answered from the authenticator written down (_next_code)."""
    if held is None:
        held = call(base, "/auth/login", ctx, {"username": user, "password": password})
    if held.get("access_token"):
        return held["access_token"]
    if not held.get("second_factor_required") or held.get("enrollment_required"):
        raise KeyError(f"the sign-in at {base} asks for more than a code: {sorted(held)}")
    done = call(base, "/auth/second-factor/verify", ctx, {"method": "totp", "code": _next_code(user)},
                token=held["pre_auth_token"])
    return done["access_token"]


def sign_in_at_the_administration(admin_base, ctx, user, password):
    """A token for ``user`` at the administration's own address. The administration holds the sign-in after the
    password: an account that holds no authenticator sets one up there (the set-up's three requests, as the page
    sends them), which finishes the sign-in, and the secret is written down for the run's later sign-ins. One that
    holds an authenticator is asked for its code (sign_in)."""
    held = call(admin_base, "/auth/login", ctx, {"username": user, "password": password})
    if held.get("access_token") or not held.get("enrollment_required"):
        return sign_in(admin_base, ctx, user, password, held)
    pending = held["pre_auth_token"]
    secret = call(admin_base, "/users/me/second-factor/totp/enroll", ctx, {"current_password": password},
                  token=pending)["secret"]
    step = int(time.time() // 30)
    call(admin_base, "/users/me/second-factor/totp/confirm", ctx, {"code": totp(secret, step=step)}, token=pending)
    _write_down(user, secret, step)           # the vault records the confirm's step as used
    return call(admin_base, "/users/me/second-factor/recovery/acknowledge", ctx, {}, token=pending)["access_token"]


def main(argv):
    flags = [a for a in argv[1:] if a.startswith("--")]
    positional = [a for a in argv if not a.startswith("--")]
    identity_only = "--identity-only" in flags
    token_only = "--token-only" in flags
    admin_flags = [a for a in flags if a.startswith("--admin-base=")]
    admin_base = admin_flags[-1].split("=", 1)[1].rstrip("/") if admin_flags else None
    if (set(flags) - {"--identity-only", "--token-only"} - set(admin_flags) or admin_base == ""
            or not 4 <= len(positional) <= 5 or (token_only and len(flags) > 1)):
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
        if token_only:
            print(sign_in(base, ctx, user, password))
            return 0
        health = call(base, "/health", ctx)
        token = sign_in(base, ctx, user, password)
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
