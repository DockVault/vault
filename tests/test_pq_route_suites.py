"""Each step of the key routes (docs/pq-key-routes-v1.json) can run with the suites it uses: each is usable, and not
only for reading, in the registry the page gets (the copy inside static/js/crypto_suites.js, as the browser's reader
builds it), and the server has a provider for each that passed its self-test.

A suite the page reads as reserved is one no browser works: a step that uses it stalls there. A registration's
challenge sealed under a reserved proof suite is never answered, and the key it was sealed to waits for ever.

The table below names, for each route of that file this build serves, the suites the page works in it and the ones
the server works in it; a route served and missing from the table, or named and not served, fails.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import crypto_providers  # noqa: E402
from app.core.crypto_providers import hybrid_kem  # noqa: E402
from app.core.crypto_suites import REGISTRY  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = json.loads((ROOT / "docs" / "pq-key-routes-v1.json").read_text(encoding="utf-8"))
HARNESS = Path(__file__).parent / "js" / "crypto_suites.js"

KEY = "dv-key-mlkem1024-p384-cg"
SEAL_AND_ANSWER = "dv-proof-registration-hybrid-v1"
IDENTITY = "dv-proof-key-change-v1"
KEY_UPDATE = "dv-proof-key-update-v1"
KEY_REGISTRATION = "dv-proof-registration-v1"
CLASSICAL_KEY = "dv-key-p384"
ENVELOPE = "dv-envelope-v2"
FINGERPRINT = "dv-fingerprint-sha384"

# route id: (suites the page works in it, suites the server works in it)
STEPS = {
    "hybrid-key-register": ((KEY, ENVELOPE), (KEY, FINGERPRINT)),
    "hybrid-key-challenge": ((SEAL_AND_ANSWER,), (SEAL_AND_ANSWER,)),
    "hybrid-key-possession": ((SEAL_AND_ANSWER, IDENTITY), (SEAL_AND_ANSWER, IDENTITY)),
    "hybrid-keys-own": ((), ()),
    "hybrid-keys-of-person": ((), ()),
    "account-statement-challenge": ((), (IDENTITY,)),
    "account-statement": ((IDENTITY,), (IDENTITY,)),
    "user-public-key": ((), ()),
    "envelope-read": ((ENVELOPE,), ()),
    "envelope-replace": ((ENVELOPE, KEY_UPDATE, IDENTITY), (KEY_UPDATE, IDENTITY)),
    "envelope-challenge": ((), (KEY_UPDATE,)),
    "envelope-wait": ((), ()),
    "key-register": ((CLASSICAL_KEY, KEY_REGISTRATION), (KEY_REGISTRATION,)),
    "vault-key-proof-challenge": ((), (IDENTITY,)),
    "vault-member-grant": ((IDENTITY,), (IDENTITY,)),
    "vault-rekey": ((IDENTITY,), (IDENTITY,)),
    "vault-index-key-put": ((IDENTITY,), (IDENTITY,)),
    # Reads that seal and open nothing here: the rows and numbers they answer are as stored.
    "key-loss-restore": ((), ()),
    "kept-rows-own": ((), ()),
    # Served, and changed by the file in a part a later release takes: in this build they work no suite of it.
    "vault-keys": ((), ()),
    "vault-index-key": ((), ()),
    "vault-member-keys": ((), ()),
    "vault-create": ((), ()),
    "vault-invite": ((), ()),
    "note-link-token-copy": ((), ()),
    "public-link-token-copy": ((), ()),
    "receiver-token-copy": ((), ()),
    "note-link-token-read": ((), ()),
    "public-link-token-read": ((), ()),
    "receiver-token-read": ((), ()),
}


def _served() -> set:
    """The (method, path) of each route the application describes, a path parameter written ``{}``."""
    from app.api import api_server
    return {(method.upper(), re.sub(r"\{[^}]*\}", "{}", path))
            for path, methods in api_server.app.openapi()["paths"].items() for method in methods}


def _contract_routes_served() -> dict:
    served = _served()
    return {r["id"]: r for r in CONTRACT["routes"]
            if (r["method"], re.sub(r"\{[^}]*\}", "{}", r["path"])) in served}


@pytest.fixture(scope="module")
def page_view() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser's reader cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS), "view"], capture_output=True, text=True, timeout=120,
                          encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_the_table_names_each_route_of_the_file_this_build_serves():
    assert set(_contract_routes_served()) == set(STEPS)


def _page_works(view: dict, name: str) -> str:
    """Why the page cannot work in ``name``, or ''."""
    (suite,) = [s for s in view["suites"] if s["name"] == name]
    if name not in view["derived"][suite["kind"]]["usable"]:
        return f"the page reads {name} as {suite['status']}"
    if suite["status"] not in ("preferred", "allowed"):
        return f"the page only reads {name} ({suite['status']})"
    return ""


@pytest.mark.parametrize("route", sorted(STEPS))
def test_each_suite_the_page_works_in_a_step_is_usable_in_the_copy_it_gets(page_view, route):
    page, _server = STEPS[route]
    assert [why for why in (_page_works(page_view, name) for name in page) if why] == []


# What the server works with Python's own hmac and hashlib, not through a provider of the set.
STANDARD_LIBRARY = {"HMAC-SHA384": "sha384", "SHA-384": "sha384", "SHA-256": "sha256"}


def _server_works(name: str) -> str:
    """Why the server cannot work in ``name``, or '': the suite is not reserved, and each part of it has a provider
    that passed its self-test. A suite of the hybrid key type is sealed with the library's HPKE, which seals and opens
    under that key type, HKDF-SHA384 and AES-256-GCM in its self-test (hybrid_kem); its other parts, and every part of
    a classical suite, come from the provider set, or from the standard library where the server computes them so."""
    suite = REGISTRY.by_name(name)
    if not suite.usable:
        return f"{name} is {suite.status}"
    providers = crypto_providers.PROVIDERS
    hybrid = any(c.alg == "MLKEM1024-P384" for c in suite.components)
    try:
        for component in suite.components:
            if hybrid and component.role in ("kem", "kdf", "aead"):
                hybrid_kem.ready()
            elif component.alg in STANDARD_LIBRARY:
                hashlib.new(STANDARD_LIBRARY[component.alg])
            elif component.role == "kem":
                providers.kem_for(suite)
            elif component.role in ("kdf", "mac", "aead"):
                getattr(providers, f"{component.role}_for")(suite)
            else:
                return f"{name}: no provider is looked for its {component.role} ({component.alg})"
    except Exception as exc:  # noqa: BLE001 -- any failure is the answer
        return f"{name}: {type(exc).__name__}: {exc}"
    return ""


@pytest.mark.parametrize("route", sorted(STEPS))
def test_each_suite_the_server_works_in_a_step_has_a_provider_that_passed_its_self_test(route):
    _page, server = STEPS[route]
    assert [why for why in (_server_works(name) for name in server) if why] == []


def test_the_registration_proof_is_one_the_page_and_the_server_both_work(page_view):
    """Named on its own: the step that stalls for ever when it is not."""
    assert _page_works(page_view, SEAL_AND_ANSWER) == "" and _server_works(SEAL_AND_ANSWER) == ""
